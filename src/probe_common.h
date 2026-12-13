#ifndef NETDIAG_PROBE_COMMON_H
#define NETDIAG_PROBE_COMMON_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint64_t now_ns;
    uint64_t deadline_ns;
} probe_clock_t;

bool probe_local_endpoint(const struct sockaddr_in *addr, socklen_t length);
bool probe_decimal(const char *s, uint16_t *out);
bool probe_endpoint(const char *ip, const char *number, bool allow_zero, struct sockaddr_in *addr);
bool probe_bind_args(int argc, char *argv[], struct sockaddr_in *addr);
bool probe_clock_start(probe_clock_t *clock, uint64_t duration_ns);
bool probe_clock_update(probe_clock_t *clock);
/* Negative on conversion error, zero at or beyond the deadline. */
int probe_remaining_ms(const probe_clock_t *clock);

#endif
