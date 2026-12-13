/* Link only to the offline test server. Socket operations never reach the network. */
#define _POSIX_C_SOURCE 200809L
#include "probe_common.h"

#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { FAKE_FD = 77 };
static const char *scenario;
static struct sockaddr_in local;
static unsigned sockets, binds, waits, reads, sends, closes, clock_calls;
static uint64_t now;
static const uint64_t deadline = UINT64_C(45000000000);
static const uint8_t frame[24] = {
    'N','D','G','P',1,1,0,0,0,0,0,1,0,1,2,3,4,5,6,7,8,9,10,11
};

static bool is(const char *name)
{
    return strcmp(scenario, name) == 0;
}

static int fail(int code)
{
    errno = code;
    return -1;
}

int __wrap_socket(int family, int type, int protocol)
{
    assert(family == AF_INET && type == (SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK));
    assert(protocol == 0 && !sockets);
    ++sockets;
    return is("socket") ? fail(EMFILE) : FAKE_FD;
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t length)
{
    assert(fd == FAKE_FD && length == sizeof local && !binds);
    ++binds;
    memcpy(&local, addr, sizeof local);
    assert(local.sin_family == AF_INET && local.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    if (!local.sin_port) {
        local.sin_port = htons(32000);
    }
    return is("bind") || is("double_fault") ? fail(EADDRINUSE) : 0;
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *length)
{
    assert(fd == FAKE_FD && *length == sizeof local);
    if (is("name")) {
        return fail(EIO);
    }
    if (is("name_length")) *length = 1;
    if (is("name_ip")) local.sin_addr.s_addr = 0;
    if (is("name_family")) local.sin_family = AF_INET6;
    if (is("name_low")) local.sin_port = htons(1023);
    if (is("name_port")) local.sin_port = htons(2001);
    memcpy(addr, &local, sizeof local);
    return 0;
}

int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    assert(id == CLOCK_MONOTONIC);
    ++clock_calls;
    if (is("clock") || (is("clock_after") && sends)) return fail(EIO);
    if (is("backward")) now = clock_calls == 1 ? 10 : 9;
    if (is("backward_after")) now = sends ? 9 : 10;
    if (is("addition")) now = UINT64_MAX - 1;
    if (is("round") && clock_calls == 2) now = deadline - 1;
    if (is("expire") && clock_calls == 2) now = deadline;
    ts->tv_sec = (time_t)(now / 1000000000);
    ts->tv_nsec = (long)(now % 1000000000);
    if (is("negative")) ts->tv_sec = -1;
    if (is("negative_ns")) ts->tv_nsec = -1;
    if (is("bad_ns")) ts->tv_nsec = 1000000000L;
    if (is("multiply")) ts->tv_sec = INT64_MAX;
    return 0;
}

int __real_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
    if (fds->fd == STDERR_FILENO) return __real_poll(fds, n, timeout);
    assert(n == 1 && fds->fd == FAKE_FD && fds->events == POLLIN && !fds->revents);
    assert(timeout > 0 && timeout <= 250 && now < deadline);
    ++waits;
    assert(waits <= 8192);
    if (is("poll")) return fail(EIO);
    if (is("wait_limit")) return fail(EINTR);
    if (is("wait_exact")) {
        if (waits == 8192) now = deadline;
        return 0;
    }
    if (is("round")) {
        assert(timeout == 1);
        now = deadline;
        return 0;
    }
    if (is("transient")) {
        now += 100000000;
        if (waits == 1) return fail(EINTR);
        if (waits == 2) return fail(EAGAIN);
        if (waits == 3) return 0;
        if (waits == 4) return 1;
    }
    if (is("busy_expire")) now += 100000000;
    if (is("poll_expire")) now = deadline;
    if (is("near")) now = deadline - 1;
    if (is("reply_limit") || is("reply_exact")) now += 50000000;
    if (is("spacing")) {
        if (waits == 2) now = 49999999;
        if (waits == 3) now = 50000000;
    }
    fds->revents = POLLIN;
    if (is("pollerr")) fds->revents |= POLLERR;
    if (is("hup")) fds->revents = POLLHUP;
    if (is("nval")) fds->revents = POLLNVAL;
    return 1;
}

/* glibc fortification can redirect poll to its checked ABI under ASan. */
int __wrap___poll_chk(struct pollfd *fds, nfds_t n, int timeout, size_t bytes)
{
    assert(n <= bytes / sizeof *fds);
    return __wrap_poll(fds, n, timeout);
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *h, int flags)
{
    assert(fd == FAKE_FD && !flags && h->msg_iovlen == 1 && h->msg_iov->iov_len == 24);
    assert(!h->msg_flags && h->msg_namelen == sizeof local && !h->msg_controllen);
    ++reads;
    assert(reads <= 4096);
    if (is("receive")) return fail(EIO);
    if (is("transient") && reads <= 2) return fail(reads == 1 ? EINTR : EAGAIN);
    struct sockaddr_in peer = local;
    peer.sin_port = htons(31000);
    if (is("family")) peer.sin_family = AF_INET6;
    if (is("ip")) peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK + 1U);
    if (is("low")) peer.sin_port = htons(1023);
    if (is("self")) peer.sin_port = local.sin_port;
    if (is("short_addr")) h->msg_namelen = 1;
    if (is("long_addr")) h->msg_namelen += 1;
    if (is("trunc") || (is("reset") && reads == 1)) h->msg_flags = MSG_TRUNC;
    memcpy(h->msg_name, &peer, sizeof peer);
    memcpy(h->msg_iov->iov_base, frame, sizeof frame);
    if (is("reset") && reads == 1) {
        h->msg_namelen = 1;
        return 24;
    }
    if (is("datagram_limit") || is("datagram_exact") || is("busy_expire")) {
        if (is("datagram_exact") && reads == 4096) now = deadline;
        return 0;
    }
    if (is("recv_expire")) now = deadline;
    if (is("family") || is("ip") || is("low") || is("self") || is("short_addr") ||
        is("long_addr") || is("trunc")) {
        if (reads == 2) now = deadline;
    }
    return 24;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t length)
{
    struct sockaddr_in peer;
    assert(fd == FAKE_FD && len == 24 && !flags && length == sizeof peer);
    memcpy(&peer, addr, sizeof peer);
    assert(probe_local_endpoint(&peer, length) && peer.sin_port == htons(31000));
    uint8_t reply[24];
    memcpy(reply, frame, sizeof reply);
    reply[5] = 2;
    assert(memcmp(buf, reply, 24) == 0 && now < deadline);
    ++sends;
    assert(sends <= 100);
    if (is("send")) return fail(EIO);
    if (is("send_short")) return 23;
    if (is("send_again")) return fail(EAGAIN);
    if (is("send_intr")) return fail(EINTR);
    if (is("spacing") && sends == 1) return 24;
    if (is("reply_limit") || (is("reply_exact") && sends < 100)) return 24;
    now = deadline;
    return 24;
}

ssize_t __real_write(int fd, const void *buf, size_t n);
ssize_t __wrap_write(int fd, const void *buf, size_t n)
{
    if (fd == STDERR_FILENO && n >= 6 && !memcmp(buf, "READY ", 6)) {
        if (is("ready")) return fail(EPIPE);
        if (is("short_ready")) return 1;
    }
    return __real_write(fd, buf, n);
}

int __wrap_close(int fd)
{
    assert(fd == FAKE_FD && sockets == 1 && !closes);
    ++closes;
    return is("close") || is("double_fault") ? fail(EINTR) : 0;
}

int __real_main(int argc, char **argv);
int __wrap_main(int argc, char **argv)
{
    scenario = getenv("PROBE_SCENARIO");
    assert(scenario);
    probe_clock_t large = {.deadline_ns = UINT64_MAX};
    assert(probe_remaining_ms(&large) == -1);
    const int status = __real_main(argc, argv);
    printf("%u %u %u %u %u %u\n", sockets, binds, waits, reads, sends, closes);
    return status;
}
