#define _POSIX_C_SOURCE 200809L
#include "probe_run.h"
#include "probe_wire.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

enum { MAX_WAITS = 256, MAX_RANDOM = 16 };

#ifndef PROBE_LAB
bool probe_client_args(int argc, char *argv[], probe_config_t *config)
{
    if (argc != 9) {
        return false;
    }
    const char *keys[] = {"--host", "--port", "--count", "--timeout-ms"};
    const char *values[4] = {0};
    for (int i = 1; i < argc; i += 2) {
        size_t k = 0;
        while (k < 4 && strcmp(argv[i], keys[k]) != 0) {
            ++k;
        }
        if (k == 4 || values[k]) {
            return false;
        }
        values[k] = argv[i + 1];
    }
    probe_config_t cfg;
    if (!probe_endpoint(values[0], values[1], false, &cfg.peer) ||
        !probe_decimal(values[2], &cfg.count) || !probe_decimal(values[3], &cfg.timeout_ms) ||
        !probe_budget_valid(cfg.count, cfg.timeout_ms)) {
        return false;
    }
    *config = cfg;
    return true;
}
#endif

static bool matches(const struct sockaddr_in *addr, socklen_t length,
                    const struct sockaddr_in *expected)
{
    return length == sizeof *addr && addr->sin_family == AF_INET &&
           addr->sin_port == expected->sin_port && addr->sin_addr.s_addr == expected->sin_addr.s_addr;
}

typedef struct {
    int fd;
    const probe_config_t *config;
    probe_clock_t *clock;
    const volatile sig_atomic_t *cancel;
    uint64_t last_return;
} run_t;

static bool active(const run_t *run)
{
    return probe_clock_update(run->clock) && !*run->cancel &&
           run->clock->now_ns < run->clock->deadline_ns;
}

static int remaining(const run_t *run, uint64_t deadline)
{
    const probe_clock_t window = {.now_ns = run->clock->now_ns, .deadline_ns = deadline};
    return probe_remaining_ms(&window);
}

static bool temporary(int error)
{
    return error == EINTR || error == EAGAIN || error == EWOULDBLOCK;
}

static bool pace(const run_t *run, unsigned *waits)
{
    const uint64_t gap = PROBE_GAP_MS * PROBE_NS_PER_MS;
    if (run->clock->deadline_ns - run->last_return <= gap) {
        return false;
    }
    const uint64_t next = run->last_return + gap;
    while (run->clock->now_ns < next) {
        const int ms = remaining(run, next);
        if (ms <= 0 || *waits >= MAX_WAITS) {
            return false;
        }
        ++*waits;
        if (poll(NULL, 0, ms) < 0 && !temporary(errno)) {
            return false;
        }
        if (!active(run)) {
            return false;
        }
    }
    return true;
}

static bool fill_nonce(const run_t *run, uint8_t *dst)
{
    size_t used = 0;
    for (unsigned i = 0; i < MAX_RANDOM && active(run); ++i) {
        const size_t left = PROBE_NONCE_SIZE - used;
        const ssize_t n = getrandom(dst + used, left, GRND_NONBLOCK);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0 || (size_t)n > left) {
            return false;
        }
        used += (size_t)n;
        if (used == PROBE_NONCE_SIZE) {
            return true;
        }
    }
    return false;
}

static const char *await_reply(const run_t *run, const probe_message_t *request,
                               uint64_t start, uint64_t end, unsigned waits, probe_result_t *row)
{
    while (run->clock->now_ns < end) {
        const int ms = remaining(run, end);
        if (ms <= 0 || waits >= MAX_WAITS) {
            return "wait_limit\n";
        }
        ++waits;
        struct pollfd pfd = {.fd = run->fd, .events = POLLIN};
        const int events = poll(&pfd, 1, ms);
        const int poll_error = errno;
        if (!active(run)) {
            return "time_or_stop\n";
        }
        if (events < 0 && temporary(poll_error)) {
            continue;
        }
        if (events < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            return "poll_error\n";
        }
        if (!events || !(pfd.revents & POLLIN) || run->clock->now_ns >= end) {
            continue;
        }

        uint8_t wire[PROBE_WIRE_SIZE];
        struct sockaddr_in peer = {0};
        struct iovec buffer = {.iov_base = wire, .iov_len = sizeof wire};
        struct msghdr header = {
            .msg_name = &peer, .msg_namelen = sizeof peer, .msg_iov = &buffer, .msg_iovlen = 1
        };
        const ssize_t n = recvmsg(run->fd, &header, 0);
        const int recv_error = errno;
        if (!active(run)) {
            return "time_or_stop\n";
        }
        const uint64_t arrival = run->clock->now_ns;
        if (n < 0) {
            if (temporary(recv_error)) {
                continue;
            }
            return "receive_error\n";
        }
        probe_message_t reply;
        if (arrival < end && !(header.msg_flags & MSG_TRUNC) && n == PROBE_WIRE_SIZE &&
            matches(&peer, header.msg_namelen, &run->config->peer) &&
            probe_decode(wire, sizeof wire, &reply) && probe_reply_matches(request, &reply)) {
            row->status = PROBE_OK;
            row->rtt_ns = arrival - start;
            return NULL;
        }
    }
    row->status = PROBE_TIMEOUT;
    return NULL;
}

static const char *run_one(run_t *run, uint32_t seq, probe_result_t *row)
{
    unsigned waits = 0;
    if (!active(run) || (seq > 1 && !pace(run, &waits))) {
        return "pace_error\n";
    }
    probe_message_t request = {.kind = PROBE_REQUEST, .seq = seq};
    uint8_t wire[PROBE_WIRE_SIZE];
    if (!fill_nonce(run, request.nonce) || !probe_encode(wire, sizeof wire, &request)) {
        return "request_error\n";
    }
    const uint64_t window = (uint64_t)run->config->timeout_ms * PROBE_NS_PER_MS;
    if (!active(run) || window > run->clock->deadline_ns - run->clock->now_ns) {
        return "window_error\n";
    }
    const uint64_t start = run->clock->now_ns;
    const ssize_t sent = send(run->fd, wire, sizeof wire, 0);
    const int error = errno;
    if (!active(run)) {
        return "time_or_stop\n";
    }
    run->last_return = run->clock->now_ns;
    *row = (probe_result_t){.seq = seq};
    if (sent < 0 && (temporary(error) || error == ENOBUFS)) {
        row->status = PROBE_SEND_ERROR;
        return NULL;
    }
    if (sent != PROBE_WIRE_SIZE) {
        return "send_error_fatal\n";
    }
    return await_reply(run, &request, start, start + window, waits, row);
}

/* Borrow fd. probe_run owns the single close on every setup/run outcome. */
static const char *setup(int fd, const probe_config_t *config)
{
    const struct sockaddr_in *peer = &config->peer;
#ifdef PROBE_LAB
    struct sockaddr_in local = config->grant->local;
#else
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
#endif
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0) {
        return "bind_error\n";
    }
    socklen_t length = sizeof local;
    if (getsockname(fd, (struct sockaddr *)&local, &length) != 0 ||
#ifdef PROBE_LAB
        !matches(&local, length, &config->grant->local)) {
#else
        !probe_local_endpoint(&local, length) || local.sin_port == peer->sin_port) {
#endif
        return "endpoint_error\n";
    }
    if (connect(fd, (const struct sockaddr *)peer, sizeof *peer) != 0) {
        return "connect_error\n";
    }
    return NULL;
}

const char *probe_run(const probe_config_t *config, probe_clock_t *clock,
                      const volatile sig_atomic_t *cancel, probe_result_t *rows)
{
    if (!config || !clock || !cancel || !rows ||
        !probe_budget_valid(config->count, config->timeout_ms) ||
#ifdef PROBE_LAB
        !config->grant || config->count != config->grant->count ||
        config->timeout_ms != config->grant->timeout_ms ||
        !matches(&config->peer, sizeof config->peer, &config->grant->peer) ||
        !probe_lab_current(config->grant)) {
#else
        !probe_local_endpoint(&config->peer, sizeof config->peer)) {
#endif
        return "config_error\n";
    }
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return "socket_error\n";
    }
    run_t run = {.fd = fd, .config = config, .clock = clock, .cancel = cancel};
    const char *error = fd == STDOUT_FILENO || fd == STDERR_FILENO
                            ? "stdio_error\n" : setup(fd, config);
    for (uint32_t i = 0; !error && i < config->count; ++i) {
        error = run_one(&run, i + 1, &rows[i]);
    }
    if (close(fd) != 0) {
        return "close_error\n";
    }
    return error;
}
