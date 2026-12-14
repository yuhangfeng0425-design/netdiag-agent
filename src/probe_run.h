#ifndef NETDIAG_PROBE_RUN_H
#define NETDIAG_PROBE_RUN_H

#include "probe_common.h"
#ifdef PROBE_LAB
#include "probe_lab.h"
#endif
#include <signal.h>
#include <stddef.h>

enum { PROBE_MAX_COUNT = 100, PROBE_MAX_MS = 1000, PROBE_NS_PER_MS = 1000000, PROBE_GAP_MS = 100 };

static inline bool probe_budget_valid(unsigned count, unsigned ms)
{
    if (!count || count > PROBE_MAX_COUNT || !ms || ms > PROBE_MAX_MS) {
        return false;
    }
    /* Both factors bounded above, at most 100000 ms before the joint check. */
    const unsigned step = ms > PROBE_GAP_MS ? ms : PROBE_GAP_MS;
    return (count - 1U) * step + ms <= 25000U;
}

typedef struct {
#ifdef PROBE_LAB
    const probe_grant_t *grant;
#endif
    struct sockaddr_in peer;
    uint16_t count;
    uint16_t timeout_ms;
} probe_config_t;

typedef enum { PROBE_OK, PROBE_TIMEOUT, PROBE_SEND_ERROR } probe_status_t;

typedef struct {
    uint32_t seq;
    probe_status_t status;
    uint64_t rtt_ns; /* Zero for missing RTT. Only PROBE_OK has a sample. */
} probe_result_t;

bool probe_client_args(int argc, char *argv[], probe_config_t *config);
/* Requires validated config, a running global clock and space for count rows.
 * A non-NULL diagnostic invalidates the entire array, including completed rows. */
const char *probe_run(const probe_config_t *config, probe_clock_t *clock,
                      const volatile sig_atomic_t *cancel, probe_result_t *rows);

#endif
