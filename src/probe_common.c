#define _POSIX_C_SOURCE 200809L
#include "probe_common.h"

#include <limits.h>
#include <string.h>
#include <time.h>

bool probe_local_endpoint(const struct sockaddr_in *addr, socklen_t length)
{
    return length == sizeof *addr && addr->sin_family == AF_INET &&
           addr->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(addr->sin_port) >= 1024;
}

bool probe_decimal(const char *s, uint16_t *out)
{
    if (!s || !out || !*s || (*s == '0' && s[1])) {
        return false;
    }
    unsigned value = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') {
            return false;
        }
        const unsigned digit = (unsigned)(*s - '0');
        if (value > (UINT16_MAX - digit) / 10U) {
            return false;
        }
        value = value * 10U + digit;
    }
    *out = (uint16_t)value;
    return true;
}

bool probe_endpoint(const char *ip, const char *number, bool allow_zero, struct sockaddr_in *addr)
{
    uint16_t port;
    if (!addr || !ip || strcmp(ip, "127.0.0.1") != 0 || !probe_decimal(number, &port) ||
        (port < 1024 && !(allow_zero && port == 0))) {
        return false;
    }
    *addr = (struct sockaddr_in){
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port)
    };
    return true;
}

bool probe_bind_args(int argc, char *argv[], struct sockaddr_in *addr)
{
    if (argc != 5) {
        return false;
    }
    const char *ip = NULL, *number = NULL;
    for (int i = 1; i < argc; i += 2) {
        if (!ip && strcmp(argv[i], "--bind") == 0) {
            ip = argv[i + 1];
        } else if (!number && strcmp(argv[i], "--port") == 0) {
            number = argv[i + 1];
        } else {
            return false;
        }
    }
    return probe_endpoint(ip, number, true, addr);
}

bool probe_clock_update(probe_clock_t *clock)
{
    struct timespec ts;
    const uint64_t billion = UINT64_C(1000000000);
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 ||
        ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) {
        return false;
    }
    const uint64_t ns = (uint64_t)ts.tv_nsec;
    if ((uint64_t)ts.tv_sec > (UINT64_MAX - ns) / billion) {
        return false;
    }
    const uint64_t now = (uint64_t)ts.tv_sec * billion + ns;
    if (now < clock->now_ns) {
        return false;
    }
    clock->now_ns = now;
    return true;
}

bool probe_clock_start(probe_clock_t *clock, uint64_t duration_ns)
{
    *clock = (probe_clock_t){0};
    if (!probe_clock_update(clock) || duration_ns > UINT64_MAX - clock->now_ns) {
        return false;
    }
    clock->deadline_ns = clock->now_ns + duration_ns;
    return true;
}

int probe_remaining_ms(const probe_clock_t *clock)
{
    if (clock->now_ns >= clock->deadline_ns) {
        return 0;
    }
    const uint64_t ns = clock->deadline_ns - clock->now_ns;
    const uint64_t ms = ns / 1000000 + (ns % 1000000 != 0);
    return ms > INT_MAX ? -1 : (int)ms;
}
