/* Test-only system call boundary. No real socket is ever created. */
#define _GNU_SOURCE
#include "probe_wire.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int grant_fd, sock = -1;
static unsigned sockets, sends, reads, replies;
static struct sockaddr_in local, peer;
static uint8_t request[PROBE_WIRE_SIZE];
static uint64_t elapsed;
static bool server;

static bool is(const char *s)
{
    return !strcmp(getenv("LAB_CASE"), s);
}

int __wrap_getresuid(uid_t *u, uid_t *e, uid_t *s)
{
    *u = *s = 65534;
    *e = is("root") ? 0 : 65534;
    return 0;
}

int __wrap_getresgid(gid_t *g, gid_t *e, gid_t *s)
{
    *g = *e = *s = 65534;
    return 0;
}

int __wrap_getgroups(int n, gid_t *list)
{
    assert(!n && !list);
    return is("groups") ? 1 : 0;
}

ssize_t __real_read(int, void *, size_t);
ssize_t __wrap_read(int fd, void *data, size_t size)
{
    if (size == 8192) {
        return snprintf(data, size, "Name:\tprobe\nCapInh:\t0000000000000000\n"
                        "CapPrm:\t0000000000000000\nCapEff:\t000000000000000%d\n"
                        "CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\n"
                        "NoNewPrivs:\t%d\n", is("cap"), !is("nnp"));
    }
    return __real_read(fd, data, size);
}

int __real_fstat(int, struct stat *);
int __wrap_fstat(int fd, struct stat *st)
{
    int rc = __real_fstat(fd, st);
    if (!rc) {
        st->st_uid = st->st_gid = 0;
        if (S_ISFIFO(st->st_mode) && is("foreign_gate")) {
            st->st_uid = 1000;
        }
    }
    return rc;
}

int __wrap_lstat(const char *name, struct stat *st)
{
    *st = (struct stat){0};
    if (!strcmp(name, "/run")) {
        st->st_mode = S_IFDIR | 0755;
    } else if (!strcmp(name, "/run/nd42.0123456789ab")) {
        st->st_mode = S_IFDIR | (is("dir") ? 0777 : 0711);
    } else {
        assert(!strcmp(name, server ? "/run/nd42.0123456789ab/s" : "/run/nd42.0123456789ab/c"));
        assert(!__wrap_fstat(grant_fd, st));
        st->st_mode = (is("symlink") ? S_IFLNK : S_IFREG) | (is("mode") ? 0600 : 0400);
        if (is("owner")) st->st_uid = 1000;
        if (is("alias")) ++st->st_nlink;
        if (is("swap")) ++st->st_ino;
    }
    return 0;
}

int __wrap_socket(int family, int type, int protocol)
{
    assert(!sockets && family == AF_INET && type == (SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC));
    assert(!protocol);
    ++sockets;
    sock = open("/dev/null", O_RDWR);
    assert(sock >= 3);
    return sock;
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t length)
{
    assert(fd == sock && length == sizeof local);
    memcpy(&local, addr, length);
    unsigned link = (unsigned)atoi(getenv("LAB_LINK"));
    assert(local.sin_family == AF_INET && ntohs(local.sin_port) == (server ? 42000U : 41000U) + link);
    assert(ntohl(local.sin_addr.s_addr) == 0xc0000201U + (link - 1) * 4 + (server ? 1U : 0U));
    peer = local;
    peer.sin_port = htons((uint16_t)((server ? 41000U : 42000U) + link));
    peer.sin_addr.s_addr = htonl(0xc0000201U + (link - 1) * 4 + (server ? 0U : 1U));
    if (is("busy")) {
        errno = EADDRINUSE;
        return -1;
    }
    return 0;
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *length)
{
    assert(fd == sock && *length == sizeof local);
    if (is("wrong_bind")) ++local.sin_port;
    memcpy(addr, &local, sizeof local);
    return 0;
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t length)
{
    assert(!server && fd == sock && length == sizeof peer && !memcmp(addr, &peer, length));
    return 0;
}

int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    int rc = __real_clock_gettime(id, ts);
    uint64_t ns = (uint64_t)ts->tv_nsec + elapsed;
    ts->tv_sec += (time_t)(ns / 1000000000);
    ts->tv_nsec = (long)(ns % 1000000000);
    return rc;
}

int __real_poll(struct pollfd *, nfds_t, int);
int __wrap_poll(struct pollfd *fds, nfds_t n, int ms)
{
    if (!n || fds[0].fd == sock) {
        if (!n || is("timeout") || (!server && is("wrong") && reads)) {
            elapsed += (uint64_t)ms * 1000000;
            return 0;
        }
        fds[0].revents = POLLIN;
        return 1;
    }
    return __real_poll(fds, n, ms);
}

int __wrap___poll_chk(struct pollfd *fds, nfds_t n, int ms, size_t size)
{
    assert(size >= n * sizeof *fds);
    return __wrap_poll(fds, n, ms);
}

ssize_t __wrap_send(int fd, const void *data, size_t len, int flags)
{
    assert(!server && fd == sock && !flags && len == sizeof request);
    ++sends;
    memcpy(request, data, len);
    if (is("send_error")) {
        errno = EAGAIN;
        return -1;
    }
    return (ssize_t)len;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    assert(fd == sock && !flags && msg->msg_namelen == sizeof peer && reads < 101);
    struct sockaddr_in src = peer;
    ++reads;
    if (is("wrong") || (server && reads == 1)) ++src.sin_port;
    if (server && reads == 2) ++src.sin_addr.s_addr;
    memcpy(msg->msg_name, &src, sizeof src);
    if (server) {
        probe_message_t m = {.kind = PROBE_REQUEST, .seq = reads == 3 ? 2U : 1U};
        assert(probe_encode(request, sizeof request, &m));
    } else {
        request[5] = PROBE_REPLY;
    }
    memcpy(msg->msg_iov[0].iov_base, request, sizeof request);
    return sizeof request;
}

ssize_t __wrap_sendto(int fd, const void *data, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t size)
{
    assert(server && fd == sock && !flags && size == sizeof peer && !memcmp(addr, &peer, size));
    assert(reads == 4 && len == sizeof request && ((const uint8_t *)data)[5] == PROBE_REPLY);
    ++replies;
    assert(!raise(SIGTERM));
    return (ssize_t)len;
}

int __real_main(int, char **);
int __wrap_main(int argc, char **argv)
{
    server = !strcmp(getenv("LAB_ROLE"), "s");
    grant_fd = argc > 4 ? atoi(argv[4]) : -1;
    int rc = __real_main(argc, argv);
    fprintf(stderr, "trace %u %u %u %u\n", sockets, sends, reads, replies);
    return rc;
}
