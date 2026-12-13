/* Offline driver. Inputs are test labels: T timeout, F not sent, or integer ns. */
#include "probe_stats.h"

#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void reject(const probe_result_t *rows, size_t n, unsigned expected, unsigned ms)
{
    probe_summary_t out;
    memset(&out, 0x5a, sizeof out);
    unsigned char snapshot[sizeof out];
    memcpy(snapshot, &out, sizeof out);
    assert(!probe_summarize(rows, n, expected, ms, &out));
    assert(memcmp(snapshot, &out, sizeof out) == 0);
}

static void contracts(void)
{
    probe_result_t rows[2] = {{1, PROBE_OK, 0}, {2, PROBE_TIMEOUT, 0}};
    assert(!probe_summarize(rows, 2, 2, 1, NULL));
    reject(NULL, 1, 1, 1);
    reject(rows, 0, 0, 1);
    reject(rows, 1, 2, 1);
    reject(rows, 2, 1, 1);
    reject(rows, SIZE_MAX, UINT_MAX, 1);
    reject(rows, 101, 101, 1);
    reject(rows, 26, 26, 1000);
    reject(rows, 1, 1, 0);
    reject(rows, 1, 1, 1001);
    reject(rows, 1, 1, UINT_MAX);
    rows[1].rtt_ns = 1;
    reject(rows, 2, 2, 1);
    rows[1].status = PROBE_SEND_ERROR;
    reject(rows, 2, 2, 1);
    rows[1].rtt_ns = 0;
    rows[1].status = (probe_status_t)99;
    reject(rows, 2, 2, 1);
    rows[1].status = PROBE_OK;
    rows[1].seq = 1;
    reject(rows, 2, 2, 1);
    rows[1].seq = 3;
    reject(rows, 2, 2, 1);
    rows[0].seq = 0;
    reject(rows, 1, 1, 1);
    rows[0].seq = 1;
    rows[0].rtt_ns = 1000000;
    reject(rows, 1, 1, 1);
    rows[0].rtt_ns = UINT64_MAX;
    reject(rows, 1, 1, 1000);
}

int main(int argc, char **argv)
{
    contracts();
    assert(argc >= 3 && argc <= 102);
    const unsigned n = (unsigned)argc - 2U;
    const unsigned ms = (unsigned)strtoul(argv[1], NULL, 10);
    probe_result_t rows[100] = {0};
    for (unsigned i = 0; i < n; ++i) {
        const char *s = argv[i + 2];
        rows[i].seq = i + 1;
        if (strcmp(s, "T") == 0) rows[i].status = PROBE_TIMEOUT;
        else if (strcmp(s, "F") == 0) rows[i].status = PROBE_SEND_ERROR;
        else rows[i].rtt_ns = strtoull(s, NULL, 10);
    }
    unsigned char snapshot[sizeof rows];
    memcpy(snapshot, rows, sizeof rows);
    probe_summary_t out;
    assert(probe_summarize(rows, n, n, ms, &out));
    assert(memcmp(snapshot, rows, sizeof rows) == 0);
    printf("%u %u %u %u %u %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
           out.attempts, out.timeout_ms, out.sent_count, out.send_errors, out.sample_count,
           out.timeouts, out.jitter_pairs, out.loss_millionths, out.p50_ns, out.p95_ns, out.jitter_ns);
    return 0;
}
