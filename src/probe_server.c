#define _POSIX_C_SOURCE 200809L
#include "probe_common.h"
#include "probe_wire.h"
#ifdef PROBE_LAB
#include "probe_lab.h"
#endif

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum {
    MAX_WAITS = 8192, MAX_DATAGRAMS = 4096, MAX_REPLIES = 100,
    STOP_CHECK_MS = 250, MIN_GAP_NS = 50000000
};
static volatile sig_atomic_t stopping;
static volatile sig_atomic_t hangup;

static void stop_server(int signo)
{
    if (signo == SIGHUP) {
        hangup = 1;
    }
    stopping = 1;
}

static bool install_handlers(void)
{
    struct sigaction action = {.sa_handler = stop_server};
    if (sigemptyset(&action.sa_mask) || sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGTERM, &action, NULL) || sigaction(SIGHUP, &action, NULL)) {
        return false;
    }
    action.sa_handler = SIG_IGN;
    return sigaction(SIGPIPE, &action, NULL) == 0;
}

/* One bounded write per line. Avoid blocking on an already full supervisor pipe. */
static bool diagnostic(const char *line)
{
    const size_t n = strlen(line);
    struct pollfd out = {.fd = STDERR_FILENO, .events = POLLOUT};
    return poll(&out, 1, 0) == 1 && out.revents == POLLOUT &&
           write(STDERR_FILENO, line, n) == (ssize_t)n;
}

typedef struct {
    struct sockaddr_in peer;
    unsigned limit;
} policy_t;

static bool permitted(const struct sockaddr_in *addr, socklen_t size,
                      const struct sockaddr_in *expected)
{
#ifdef PROBE_LAB
    return size == sizeof *addr && addr->sin_family == AF_INET &&
           addr->sin_addr.s_addr == expected->sin_addr.s_addr && addr->sin_port == expected->sin_port;
#else
    (void)expected;
    return probe_local_endpoint(addr, size);
#endif
}

static const char *start_server(int fd, struct sockaddr_in *local)
{
    const struct sockaddr_in requested = *local;
    if (bind(fd, (struct sockaddr *)local, sizeof *local) != 0) {
        return "bind_error\n";
    }
    socklen_t length = sizeof *local;
    if (getsockname(fd, (struct sockaddr *)local, &length) != 0 ||
        !permitted(local, length, &requested) ||
        (requested.sin_port && requested.sin_port != local->sin_port)) {
        return "endpoint_error\n";
    }
    char line[32];
    const int n = snprintf(line, sizeof line, "READY %u\n", (unsigned)ntohs(local->sin_port));
    if (n <= 0 || (size_t)n >= sizeof line || !diagnostic(line)) {
        return "ready_error\n";
    }
    return NULL;
}

typedef struct {
    const policy_t *policy;
    unsigned datagrams;
    unsigned replies;
    uint64_t last_reply_ns;
} server_counts_t;

static const char *handle_request(int fd, in_port_t port, probe_clock_t *clock,
                                  server_counts_t *counts)
{
    if (counts->datagrams >= MAX_DATAGRAMS) {
        return "datagram_limit\n";
    }
    struct sockaddr_in peer = {0};
    uint8_t wire[PROBE_WIRE_SIZE];
    struct iovec buffer = {.iov_base = wire, .iov_len = sizeof wire};
    struct msghdr header = {
        .msg_name = &peer, .msg_namelen = sizeof peer, .msg_iov = &buffer, .msg_iovlen = 1
    };
    const ssize_t size = recvmsg(fd, &header, 0);
    if (size < 0) {
        return (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                   ? NULL : "receive_error\n";
    }
    ++counts->datagrams;
    probe_message_t message;
    if ((header.msg_flags & MSG_TRUNC) ||
        !permitted(&peer, header.msg_namelen, &counts->policy->peer) ||
        peer.sin_port == port ||
        size != PROBE_WIRE_SIZE || !probe_decode(wire, sizeof wire, &message) ||
        message.kind != PROBE_REQUEST || message.seq > counts->policy->limit) {
        return NULL;
    }

    if (!probe_clock_update(clock)) {
        return "clock_error\n";
    }
    if (stopping || clock->now_ns >= clock->deadline_ns ||
        (counts->replies && clock->now_ns - counts->last_reply_ns < MIN_GAP_NS)) {
        return NULL;
    }
    if (counts->replies >= counts->policy->limit) {
        return "reply_limit\n";
    }
    message.kind = PROBE_REPLY;
    if (!probe_encode(wire, sizeof wire, &message) ||
        sendto(fd, wire, sizeof wire, 0, (struct sockaddr *)&peer, sizeof peer) != PROBE_WIRE_SIZE) {
        return "send_error\n";
    }
    ++counts->replies;
    /* Start spacing after the successful send, even if the process was preempted. */
    if (!probe_clock_update(clock)) {
        return "clock_error\n";
    }
    counts->last_reply_ns = clock->now_ns;
    return NULL;
}

static const char *serve(int fd, in_port_t port, probe_clock_t *clock, const policy_t *policy)
{
    server_counts_t counts = {.policy = policy};
    unsigned waits = 0;
    while (!stopping) {
        if (!probe_clock_update(clock)) {
            return "clock_error\n";
        }
        const int remaining = probe_remaining_ms(clock);
        if (remaining < 0) {
            return "clock_error\n";
        }
        if (remaining == 0) {
            break;
        }
        if (waits >= MAX_WAITS) {
            return "wait_limit\n";
        }
        ++waits;
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        /* Bound the race between checking the signal flag and entering poll. */
        const int events = poll(&pfd, 1, remaining < STOP_CHECK_MS ? remaining : STOP_CHECK_MS);
        if (events < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            return "poll_error\n";
        }
        if (!events || !pfd.revents) {
            continue;
        }
        if (pfd.revents != POLLIN) {
            return "poll_event\n";
        }
        if (!probe_clock_update(clock)) {
            return "clock_error\n";
        }
        if (stopping || clock->now_ns >= clock->deadline_ns) {
            break;
        }
        const char *error = handle_request(fd, port, clock, &counts);
        if (error) {
            return error;
        }
    }
    return NULL;
}

int main(int argc, char *argv[])
{
    if (!install_handlers()) {
        diagnostic("signal_error\n");
        return 3;
    }
#ifdef PROBE_LAB
    probe_grant_t grant;
    if (!probe_lab_load(argc, argv, 's', &grant)) {
        diagnostic("grant_error\n");
        return 2;
    }
    struct sockaddr_in local = grant.local;
    const policy_t policy = {.peer = grant.peer, .limit = grant.count};
#else
    const policy_t policy = {.limit = MAX_REPLIES};
    struct sockaddr_in local;
    if (!probe_bind_args(argc, argv, &local)) {
        diagnostic("argument_error\n");
        return 2;
    }
#endif
    probe_clock_t clock;
    if (!probe_clock_start(&clock, UINT64_C(45000000000))) {
        diagnostic("clock_error\n");
        return 3;
    }
#ifdef PROBE_LAB
    if (!probe_lab_current(&grant)) {
        diagnostic("grant_error\n");
        return 2;
    }
#endif
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        diagnostic("socket_error\n");
        return 3;
    }
    const char *error = fd == STDERR_FILENO ? "ready_error\n" : start_server(fd, &local);
    if (!error && !stopping) {
        error = serve(fd, local.sin_port, &clock, &policy);
    }
    const bool close_failed = close(fd) != 0;
    if (!error && hangup) {
        error = "hangup_error\n";
    }
    if (error) {
        diagnostic(error);
    }
    if (close_failed) {
        diagnostic("close_error\n");
    }
    return error || close_failed ? 3 : 0;
}
