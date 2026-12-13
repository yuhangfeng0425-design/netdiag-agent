#include "probe_stats.h"

#include <stdlib.h>

static int compare_ns(const void *a, const void *b)
{
    const uint64_t left = *(const uint64_t *)a;
    const uint64_t right = *(const uint64_t *)b;
    return (left > right) - (left < right);
}

/* Both callers establish 1 <= divisor <= PROBE_MAX_COUNT. */
static uint64_t round_half_up(uint64_t total, unsigned divisor)
{
    return total / divisor + (total % divisor >= (divisor + 1U) / 2U);
}

bool probe_summarize(const probe_result_t *rows, size_t length, unsigned expected,
                     unsigned timeout_ms, probe_summary_t *out)
{
    if (!rows || !out || length != expected || !probe_budget_valid(expected, timeout_ms)) {
        return false;
    }
    probe_summary_t s = {.attempts = expected, .timeout_ms = timeout_ms};
    uint64_t samples[PROBE_MAX_COUNT];
    uint64_t variation = 0;
    const uint64_t limit = (uint64_t)timeout_ms * PROBE_NS_PER_MS;
    for (size_t i = 0; i < length; ++i) {
        const probe_result_t *r = &rows[i];
        if (r->seq != i + 1 || (r->status != PROBE_OK && r->rtt_ns != 0)) {
            return false;
        }
        switch (r->status) {
        case PROBE_SEND_ERROR:
            ++s.send_errors;
            break;
        case PROBE_TIMEOUT:
            ++s.sent_count;
            ++s.timeouts;
            break;
        case PROBE_OK:
            if (r->rtt_ns >= limit) {
                return false;
            }
            if (s.sample_count) {
                const uint64_t prev = samples[s.sample_count - 1];
                const uint64_t delta = prev > r->rtt_ns ? prev - r->rtt_ns : r->rtt_ns - prev;
                if (delta > UINT64_MAX - variation) {
                    return false;
                }
                variation += delta;
                ++s.jitter_pairs;
            }
            samples[s.sample_count++] = r->rtt_ns;
            ++s.sent_count;
            break;
        default:
            return false;
        }
    }
    if (s.attempts != s.sent_count + s.send_errors ||
        s.sent_count != s.sample_count + s.timeouts) {
        return false;
    }
    if (s.sent_count) {
        s.loss_millionths = round_half_up(UINT64_C(1000000) * s.timeouts, s.sent_count);
    }
    if (s.jitter_pairs) {
        s.jitter_ns = round_half_up(variation, s.jitter_pairs);
    }
    const unsigned k = s.sample_count;
    if (k) {
        qsort(samples, k, sizeof samples[0], compare_ns);
        s.p50_ns = samples[(50U * k + 99U) / 100U - 1U];
        s.p95_ns = samples[(95U * k + 99U) / 100U - 1U];
    }
    *out = s;
    return true;
}
