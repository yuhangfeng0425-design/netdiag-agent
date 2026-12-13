/* Offline only. All UDP operations and time are scripted in this executable. */
#define _POSIX_C_SOURCE 200809L
#include "probe_run.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

enum { FD = 75, MS = 1000000 };
static const char *scenario;
static uint64_t now = 999999999, last_return, start;
static unsigned sockets, binds, connects, randoms, sends, polls, reads, closes, writes, finishes;
static unsigned pace_calls;
static struct sockaddr_in remote;
static uint8_t request[24], previous[24];

static bool is(const char *s)
{
    return strcmp(scenario, s) == 0;
}

static int fail(int code)
{
    errno = code;
    return -1;
}

int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    assert(id == CLOCK_MONOTONIC);
    if (is("clock") || (is("clock_recv") && reads)) return fail(EIO);
    ts->tv_sec = (time_t)(now / 1000000000);
    ts->tv_nsec = (long)(now % 1000000000);
    if (is("negative")) ts->tv_sec = -1;
    if (is("bad_nsec")) ts->tv_nsec = 1000000000L;
    if (is("overflow")) ts->tv_sec = INT64_MAX;
    if (is("add_overflow")) {
        ts->tv_sec = (time_t)(UINT64_MAX / 1000000000);
        ts->tv_nsec = (long)(UINT64_MAX % 1000000000);
    }
    return 0;
}

int __wrap_socket(int family, int type, int protocol)
{
    assert(!sockets && family == AF_INET && !protocol);
    assert(type == (SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC));
    ++sockets;
    return is("socket") ? fail(EMFILE) : FD;
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t length)
{
    struct sockaddr_in local;
    assert(fd == FD && !binds && length == sizeof local);
    memcpy(&local, addr, length);
    assert(local.sin_family == AF_INET && !local.sin_port);
    assert(local.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    ++binds;
    return is("bind") ? fail(EADDRINUSE) : 0;
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *length)
{
    assert(fd == FD && binds && *length == sizeof remote);
    const struct sockaddr_in local = {
        .sin_family = AF_INET, .sin_addr.s_addr = is("local_ip") ? 0 : htonl(INADDR_LOOPBACK),
        .sin_port = htons((uint16_t)(is("local_low") ? 1 : is("self") ? 42000 : 31000))
    };
    memcpy(addr, &local, sizeof local);
    if (is("local_size")) *length = 0;
    return is("name") ? fail(EIO) : 0;
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t length)
{
    assert(fd == FD && length == sizeof remote && !connects);
    memcpy(&remote, addr, length);
    assert(remote.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    assert(remote.sin_family == AF_INET && ntohs(remote.sin_port) >= 1024);
    ++connects;
    return is("connect") ? fail(ECONNREFUSED) : 0;
}

ssize_t __wrap_getrandom(void *buf, size_t n, unsigned flags)
{
    assert(connects && n && n <= 12 && flags == GRND_NONBLOCK);
    ++randoms;
    if (is("random_intr") && randoms == 1) return fail(EINTR);
    if (is("random_exact") && randoms < 16) return fail(EINTR);
    if (is("random_limit")) return fail(EINTR);
    if (is("random_again")) return fail(EAGAIN);
    if (is("random_hard")) return fail(EIO);
    if (is("random_zero")) return 0;
    if (is("random_short")) n = 1;
    if (is("window")) now += UINT64_C(29900000000);
    if (is("expire")) now += UINT64_C(30000000000);
    memset(buf, (int)(sends + 1), n);
    return (ssize_t)n;
}

ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags)
{
    assert(fd == FD && n == 24 && !flags && connects && sends < 100);
    assert(!sends || now - last_return >= 100 * MS);
    memcpy(previous, request, 24);
    memcpy(request, buf, 24);
    ++sends;
    assert(!memcmp(request, "NDGP\1\1\0\0\0\0\0", 11) && request[11] == sends);
    for (size_t i = 12; i < 24; ++i) assert(request[i] == sends);
    start = now;
    if (is("pace") || is("pace_intr")) now += 17 * MS;
    last_return = now;
    if (is("mixed") && sends == 2) return fail(ENOBUFS);
    if (is("again") || (is("pace") && sends == 1)) return fail(EAGAIN);
    if (is("send_intr")) return fail(EINTR);
    if (is("nobufs")) return fail(ENOBUFS);
    if (is("badfd")) return fail(EBADF);
    if (is("late_error") && sends == 2) return fail(ECONNREFUSED);
    if (is("short")) return 23;
    return 24;
}

int __real_poll(struct pollfd *p, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *p, nfds_t n, int timeout)
{
    if (!n) {
        assert(!p && timeout > 0 && timeout <= 100);
        ++pace_calls;
        if (is("pace_intr") && pace_calls == 1) return fail(EINTR);
        if (is("pace_limit")) return fail(EINTR);
        now += (uint64_t)timeout * MS;
        return 0;
    }
    assert(n == 1);
    if (p->fd != FD) {
        if (is("blocked") && p->fd == STDOUT_FILENO) return 0;
        return __real_poll(p, n, timeout);
    }
    assert(timeout > 0 && timeout <= 1000 && p->events == POLLIN && !p->revents);
    ++polls;
    if (is("poll")) return fail(EIO);
    if (is("poll_limit")) return fail(EINTR);
    if (is("poll_exact") && polls < 256) return 0;
    if (is("early")) {
        if (polls == 1) {
            now += 200 * MS - 1;
            return 0;
        }
        assert(timeout == 1);
    }
    if (is("transient")) {
        now += MS;
        assert(timeout == 201 - (int)polls);
        if (polls == 1) return fail(EINTR);
        if (polls == 2) return fail(EAGAIN);
        if (polls == 3) return 1;
    }
    if (is("silent") || (is("mixed") && sends == 3) || (is("third") && sends == 1)) {
        now += (uint64_t)timeout * MS;
        return 0;
    }
    if (is("global")) now += UINT64_C(30000000000);
    p->revents = POLLIN;
    if (is("pollerr")) p->revents |= POLLERR;
    if (is("hup")) p->revents = POLLHUP;
    if (is("nval")) p->revents = POLLNVAL;
    return 1;
}

int __wrap___poll_chk(struct pollfd *p, nfds_t n, int timeout, size_t bytes)
{
    assert(n <= bytes / sizeof *p);
    return __wrap_poll(p, n, timeout);
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *h, int flags)
{
    assert(fd == FD && !flags && h->msg_namelen == sizeof remote && !h->msg_flags);
    assert(h->msg_iovlen == 1 && h->msg_iov->iov_len == 24);
    ++reads;
    if (is("receive")) return fail(EIO);
    if (is("refused")) return fail(ECONNREFUSED);
    if (is("transient") && reads < 3) return fail(reads == 1 ? EAGAIN : EINTR);
    struct sockaddr_in src = remote;
    uint8_t *wire = h->msg_iov->iov_base;
    memcpy(wire, request, 24);
    wire[5] = 2;
    if (is("mixed")) now += sends == 1 ? 10 * MS : sends == 4 ? 30 * MS : 20 * MS;
    if (is("half") && sends == 3) ++now;
    if (is("before")) now = start + 200 * MS - 1;
    if (is("at")) now = start + 200 * MS;
    if (is("after")) now = start + 200 * MS + 1;
    if (is("cross")) now += 2;
    if (is("backward")) --now;
    if (is("old") && reads == 2) {
        memcpy(wire, previous, 24);
        wire[5] = 2;
    }
    if (is("invalid_stream")) {
        now += 40 * MS;
        wire[12] ^= 1;
    }
    if (reads == 1) {
        if (is("trunc")) h->msg_flags = MSG_TRUNC;
        if (is("addr_short")) h->msg_namelen = 1;
        if (is("addr_long")) ++h->msg_namelen;
        if (is("family")) src.sin_family = AF_INET6;
        if (is("ip")) src.sin_addr.s_addr = htonl(INADDR_LOOPBACK + 1U);
        if (is("port")) src.sin_port = htons(42001);
        if (is("nonce")) wire[23] ^= 1;
        if (is("future")) ++wire[11];
        if (is("direction")) wire[5] = 1;
        if (is("reserved")) wire[6] = 1;
    }
    memcpy(h->msg_name, &src, sizeof src);
    if (is("short_reply") && reads == 1) return 23;
    return 24;
}

ssize_t __real_write(int fd, const void *buf, size_t n);
ssize_t __wrap_write(int fd, const void *buf, size_t n)
{
    if (fd == STDOUT_FILENO) {
        assert(closes && n <= 512);
        ++writes;
        if (is("output_intr") && writes == 1) return fail(EINTR);
        if (is("output_limit")) return fail(EINTR);
        if (is("output_zero")) return 0;
        if (is("epipe")) return fail(EPIPE);
        if (is("partial") && writes > 1) return fail(EIO);
        if ((is("partial") || is("short_write")) && writes == 1) n = 5;
    }
    return __real_write(fd, buf, n);
}

int __real_close(int fd);
int __wrap_close(int fd)
{
    if (fd == FD) {
        assert(!closes && sockets);
        ++closes;
        return is("close") ? fail(EINTR) : 0;
    }
    assert(fd == STDOUT_FILENO && !finishes);
    ++finishes;
    const int rc = __real_close(fd);
    return is("close_out") ? fail(EIO) : rc;
}

int __real_main(int argc, char **argv);
int __wrap_main(int argc, char **argv)
{
    scenario = getenv("CLIENT_SCENARIO");
    assert(scenario);
    /* A direct C caller must not bypass the CLI's peer or count checks. */
    probe_config_t cfg = {
        .peer = {.sin_family = AF_INET, .sin_port = htons(42000)}, .count = 1, .timeout_ms = 1
    };
    probe_clock_t clock = {0};
    probe_result_t row;
    volatile sig_atomic_t cancel = 0;
    assert(probe_run(&cfg, &clock, &cancel, &row) && !sockets);
    cfg.peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    cfg.count = 101;
    assert(probe_run(&cfg, &clock, &cancel, &row) && !sockets);
    const int rc = __real_main(argc, argv);
    assert(closes == sockets - (unsigned)is("socket"));
    fprintf(stderr, "trace %u %u %u %u %u %u %u %u %u %u\n", sockets, binds, connects,
            randoms, sends, polls, reads, closes, writes, finishes);
    return rc;
}
