#ifndef NETDIAG_PROBE_STATS_H
#define NETDIAG_PROBE_STATS_H

#include "probe_run.h"

typedef struct {
    unsigned attempts, timeout_ms, sent_count, send_errors, sample_count, timeouts;
    unsigned jitter_pairs;
    uint64_t loss_millionths; /* Present iff sent_count > 0. */
    uint64_t p50_ns, p95_ns;   /* Present iff sample_count > 0. */
    uint64_t jitter_ns;        /* Present iff jitter_pairs > 0. */
} probe_summary_t;

/* Disjoint rows and output. Missing metrics have zero storage and render as null.
 * Requires exactly expected rows. No writes on failure or changes to input. */
bool probe_summarize(const probe_result_t *rows, size_t length, unsigned expected,
                     unsigned timeout_ms, probe_summary_t *out);

#endif
