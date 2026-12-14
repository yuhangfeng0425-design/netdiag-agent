#define _GNU_SOURCE
#include "probe_lab.h"
#include "probe_run.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { GRANT_LIMIT = 512, LAB_UID = 65534 };

static bool number(const char *s, uint64_t *out)
{
    uint64_t value = 0;
    if (!*s || (*s == '0' && s[1])) {
        return false;
    }
    for (; *s; ++s) {
        const unsigned digit = (unsigned)(*s - '0');
        if (digit > 9 || value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static bool token(const char *s, size_t length)
{
    return strlen(s) == length && strspn(s, "0123456789abcdef") == length;
}

static bool read_proc(const char *path, char *dst, size_t capacity)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = read(fd, dst, capacity);
    if (close(fd) || n <= 0 || (size_t)n >= capacity) {
        return false;
    }
    dst[n] = 0;
    return true;
}

static bool unprivileged(void)
{
    uid_t u, e, s;
    gid_t g, eg, sg;
    char status[8192];
    if (getresuid(&u, &e, &s) || getresgid(&g, &eg, &sg) ||
        u != LAB_UID || e != u || s != u || g != LAB_UID || eg != g || sg != g ||
        getgroups(0, NULL) != 0 || !read_proc("/proc/self/status", status, sizeof status)) {
        return false;
    }
    const char *required[] = {
        "\nCapInh:\t0000000000000000\n", "\nCapPrm:\t0000000000000000\n",
        "\nCapEff:\t0000000000000000\n", "\nCapBnd:\t0000000000000000\n",
        "\nCapAmb:\t0000000000000000\n", "\nNoNewPrivs:\t1\n"
    };
    for (size_t i = 0; i < sizeof required / sizeof *required; ++i) {
        if (!strstr(status, required[i])) {
            return false;
        }
    }
    return true;
}

static bool owned(const struct stat *st, mode_t mode)
{
    return st->st_uid == 0 && st->st_gid == 0 && st->st_mode == mode;
}

/* Traverse only root-controlled components. stat works without permission
 * to reopen the root-only file. The controller keeps its 0700 ledger separate. */
static bool source(const char *tag, char role, int fd, int gate, struct stat *pipe_info)
{
    char dir[40], file[48];
    struct stat root, folder, path, actual;
    if (!token(tag, 12) || (role != 'c' && role != 's') ||
        snprintf(dir, sizeof dir, "/run/nd42.%s", tag) != 22 ||
        snprintf(file, sizeof file, "%s/%c", dir, role) != 24) {
        return false;
    }
    return lstat("/run", &root) == 0 && owned(&root, S_IFDIR | 0755) &&
           lstat(dir, &folder) == 0 && owned(&folder, S_IFDIR | 0711) &&
           lstat(file, &path) == 0 && owned(&path, S_IFREG | 0400) && path.st_nlink == 1 &&
           path.st_size > 0 && path.st_size <= GRANT_LIMIT &&
           fstat(fd, &actual) == 0 && actual.st_dev == path.st_dev && actual.st_ino == path.st_ino &&
           (fcntl(fd, F_GETFL) & (O_PATH | O_ACCMODE)) == O_RDONLY &&
           lseek(fd, 0, SEEK_CUR) == 0 &&
           fstat(gate, pipe_info) == 0 && owned(pipe_info, S_IFIFO | 0600) &&
           (fcntl(gate, F_GETFL) & (O_PATH | O_ACCMODE)) == O_RDONLY;
}

static bool released(int gate)
{
    char bytes[2];
    struct pollfd p = {.fd = gate, .events = POLLIN};
    return poll(&p, 1, 1500) == 1 && (p.revents & POLLIN) &&
           read(gate, bytes, 2) == 1 && bytes[0] == '!' &&
           poll(&p, 1, 500) == 1 && p.revents == POLLHUP && read(gate, bytes, 1) == 0;
}

static bool process_matches(const char *start, const char *boot)
{
    char buf[4096], id[64];
    if (!read_proc("/proc/self/stat", buf, sizeof buf) ||
        !read_proc("/proc/sys/kernel/random/boot_id", id, sizeof id) ||
        strlen(id) != 37 || id[36] != '\n') {
        return false;
    }
    id[36] = 0;
    /* Field 2 (comm) may itself contain spaces and parentheses. */
    char *p = strrchr(buf, ')');
    if (!p || strcmp(id, boot)) {
        return false;
    }
    ++p;
    for (int field = 3; field <= 22; ++field) {
        if (!p || *p++ != ' ') {
            return false;
        }
        if (field < 22) {
            p = strchr(p, ' ');
        }
    }
    char *end = strchr(p, ' ');
    if (!end) {
        return false;
    }
    *end = 0;
    return *p && !strcmp(start, p);
}

static bool endpoint(const char *ip, const char *port, unsigned link, bool server,
                     struct sockaddr_in *address)
{
    uint16_t n;
    const uint32_t expected = UINT32_C(0xc0000201) + (link - 1) * 4 + (server ? 1U : 0U);
    *address = (struct sockaddr_in){.sin_family = AF_INET};
    if (inet_pton(AF_INET, ip, &address->sin_addr) != 1 ||
        address->sin_addr.s_addr != htonl(expected) || !probe_decimal(port, &n) ||
        n != (server ? 42000U : 41000U) + link) {
        return false;
    }
    address->sin_port = htons(n);
    return true;
}

/* Exactly one ASCII record. All authorities below come from the inherited
 * inode, the kernel or the compiled map, never from an environment variable. */
static bool decode(char *data, size_t n, const char *tag, char role, const struct stat *gate,
                   probe_grant_t *out)
{
    enum { MAGIC, TAG, ROLE, LINK, RUN, BATCH, COUNT, TIMEOUT, LOCAL, PORT, PEER, REMOTE,
           BOOT, PID, PPID, START, NETDEV, NETINO, PIPEDEV, PIPEINO, ISSUED, EXPIRES, FIELDS };
    char *v[FIELDS];
    if (!n || n > GRANT_LIMIT || data[n-1] != '\n' || memchr(data, 0, n)) {
        return false;
    }
    data[n-1] = 0;
    for (int i = 0; i < FIELDS; ++i) {
        v[i] = strsep(&data, " ");
        if (!v[i] || !*v[i]) {
            return false;
        }
    }
    if (data || strcmp(v[MAGIC], "ND42v1") || strcmp(v[TAG], tag) ||
        v[ROLE][0] != role || v[ROLE][1] || strlen(v[LINK]) != 2 || v[LINK][0] != 'L' ||
        v[LINK][1] < '1' || v[LINK][1] > '3' || !token(v[RUN], 32) || !token(v[BATCH], 32)) {
        return false;
    }
    unsigned link = (unsigned)(v[LINK][1] - '0');
    probe_grant_t g = {0};
    struct stat ns;
    uint64_t pid, parent, dev, ino, pipe_dev, pipe_ino, issued;
    probe_clock_t now = {0};
    if (!probe_decimal(v[COUNT], &g.count) || !probe_decimal(v[TIMEOUT], &g.timeout_ms) ||
        !probe_budget_valid(g.count, g.timeout_ms) ||
        !endpoint(v[LOCAL], v[PORT], link, role == 's', &g.local) ||
        !endpoint(v[PEER], v[REMOTE], link, role == 'c', &g.peer) ||
        !number(v[PID], &pid) || pid != (uint64_t)getpid() ||
        !number(v[PPID], &parent) || parent <= 1 || parent != (uint64_t)getppid() ||
        !process_matches(v[START], v[BOOT]) || stat("/proc/self/ns/net", &ns) ||
        !number(v[NETDEV], &dev) || dev != ns.st_dev || !number(v[NETINO], &ino) || ino != ns.st_ino ||
        !number(v[PIPEDEV], &pipe_dev) || pipe_dev != gate->st_dev ||
        !number(v[PIPEINO], &pipe_ino) || pipe_ino != gate->st_ino ||
        !number(v[ISSUED], &issued) || !number(v[EXPIRES], &g.expires) ||
        !probe_clock_update(&now) || issued > now.now_ns || now.now_ns >= g.expires ||
        g.expires - issued > UINT64_C(3000000000)) {
        return false;
    }
    memcpy(g.link, v[LINK], sizeof g.link);
    memcpy(g.run, v[RUN], sizeof g.run);
    memcpy(g.batch, v[BATCH], sizeof g.batch);
    *out = g;
    return true;
}

bool probe_lab_current(const probe_grant_t *grant)
{
    probe_clock_t now = {0};
    return probe_clock_update(&now) && now.now_ns < grant->expires;
}

bool probe_lab_load(int argc, char *argv[], char role, probe_grant_t *out)
{
    uint16_t fd, gate;
    struct stat info;
    char data[GRANT_LIMIT + 1];
    if (argc != 7 || strcmp(argv[1], "--tag") || strcmp(argv[3], "--grant-fd") ||
        strcmp(argv[5], "--gate-fd") || !probe_decimal(argv[4], &fd) ||
        !probe_decimal(argv[6], &gate) || fd < 3 || gate < 3 || fd == gate ||
        !unprivileged() || fstat(gate, &info) || !owned(&info, S_IFIFO | 0600) ||
        !released(gate) || !source(argv[2], role, fd, gate, &info)) {
        return false;
    }
    ssize_t n = read(fd, data, sizeof data);
    int file_error = close(fd);
    int gate_error = close(gate);
    return !file_error && !gate_error && n > 0 &&
           decode(data, (size_t)n, argv[2], role, &info, out);
}
