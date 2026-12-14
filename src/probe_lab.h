#ifndef NETDIAG_PROBE_LAB_H
#define NETDIAG_PROBE_LAB_H

#include "probe_common.h"

typedef struct {
    struct sockaddr_in local, peer;
    uint16_t count, timeout_ms;
    char link[3], run[33], batch[33];
    uint64_t expires;
} probe_grant_t;

/* Only the lab executables link this entry. No user-selected endpoint. */
bool probe_lab_load(int argc, char *argv[], char role, probe_grant_t *out);
bool probe_lab_current(const probe_grant_t *grant);

#endif
