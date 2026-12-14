#define _POSIX_C_SOURCE 200809L
#include "probe_run.h"
#include "probe_stats.h"

#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { LINE_LIMIT = 512, OUTPUT_LIMIT = 65536, WRITE_LIMIT = 512 };
static volatile sig_atomic_t cancelled;

static void stop(int signo)
{
    (void)signo;
    cancelled = 1;
}

static bool handlers(void)
{
    struct sigaction action = {.sa_handler = stop};
    if (sigemptyset(&action.sa_mask) || sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGTERM, &action, NULL) || sigaction(SIGHUP, &action, NULL)) {
        return false;
    }
    action.sa_handler = SIG_IGN;
    return sigaction(SIGPIPE, &action, NULL) == 0;
}

static int diagnostic(const char *message, int code)
{
    struct pollfd pfd = {.fd = STDERR_FILENO, .events = POLLOUT};
    if (poll(&pfd, 1, 0) == 1 && pfd.revents == POLLOUT) {
        const size_t n = strlen(message);
        const ssize_t written = write(STDERR_FILENO, message, n);
        (void)written; /* Already failing. Never retry a diagnostic. */
    }
    return code;
}

typedef struct {
    char data[OUTPUT_LIMIT];
    size_t size;
    const char *identity;
    unsigned version;
} batch_t;

static bool append(batch_t *batch, const char *line, int n)
{
    if (n <= 0 || n > LINE_LIMIT || (size_t)n > sizeof batch->data - batch->size) {
        return false;
    }
    memcpy(batch->data + batch->size, line, (size_t)n);
    batch->size += (size_t)n;
    return true;
}

/* Fixed ASCII decimal point, integer millionths only. */
static bool decimal(char dst[32], bool present, uint64_t value)
{
    if (!present) {
        memcpy(dst, "null", 5);
        return true;
    }
    const int n = snprintf(dst, 32, "%" PRIu64 ".%06" PRIu64, value / 1000000, value % 1000000);
    return n > 0 && n < 32;
}

static bool append_probe(batch_t *batch, const probe_result_t *row)
{
    const bool ok = row->status == PROBE_OK;
    const bool timeout = row->status == PROBE_TIMEOUT;
    char rtt[32], line[LINE_LIMIT + 1];
    if ((!ok && !timeout && row->status != PROBE_SEND_ERROR) || !decimal(rtt, ok, row->rtt_ns)) {
        return false;
    }
    const int n = snprintf(line, sizeof line,
        "{\"schema_version\":%u,\"type\":\"probe\",%s,\"seq\":%" PRIu32
        ",\"sent\":%s,\"received\":%s,\"rtt_ms\":%s,\"timeout\":%s,\"status\":\"%s\"}\n",
        batch->version, batch->identity, row->seq, ok || timeout ? "true" : "false", ok ? "true" : "false", rtt,
        timeout ? "true" : "false", ok ? "ok" : timeout ? "timeout" : "send_error");
    return append(batch, line, n);
}

static bool append_summary(batch_t *batch, const probe_summary_t *s)
{
    char loss[32], p50[32], p95[32], jitter[32], line[LINE_LIMIT + 1];
    if (!decimal(loss, s->sent_count > 0, s->loss_millionths) ||
        !decimal(p50, s->sample_count > 0, s->p50_ns) ||
        !decimal(p95, s->sample_count > 0, s->p95_ns) ||
        !decimal(jitter, s->jitter_pairs > 0, s->jitter_ns)) {
        return false;
    }
    const int n = snprintf(line, sizeof line,
        "{\"schema_version\":%u,\"type\":\"summary\",%s,"
        "\"attempts\":%u,\"timeout_ms\":%u,\"sent_count\":%u,\"send_errors\":%u,"
        "\"sample_count\":%u,\"timeouts\":%u,\"loss_rate\":%s,\"rtt_p50_ms\":%s,"
        "\"rtt_p95_ms\":%s,\"jitter_pairs\":%u,\"jitter_ms\":%s}\n",
        batch->version, batch->identity,
        s->attempts, s->timeout_ms, s->sent_count, s->send_errors, s->sample_count,
        s->timeouts, loss, p50, p95, s->jitter_pairs, jitter);
    return append(batch, line, n);
}

static bool live(probe_clock_t *clock)
{
    return !cancelled && probe_clock_update(clock) && clock->now_ns < clock->deadline_ns;
}

static bool emit(const batch_t *batch, probe_clock_t *clock)
{
    /* Never change shared descriptor flags. Require a supervised, dedicated sink. */
    size_t offset = 0;
    for (unsigned i = 0; i < WRITE_LIMIT && offset < batch->size; ++i) {
        if (!live(clock)) {
            return false;
        }
        struct pollfd out = {.fd = STDOUT_FILENO, .events = POLLOUT};
        const int ms = probe_remaining_ms(clock);
        if (ms <= 0) {
            return false;
        }
        const int events = poll(&out, 1, ms > 500 ? 500 : ms);
        if (events < 0 && errno == EINTR) {
            continue;
        }
        if (events != 1 || out.revents != POLLOUT || !live(clock)) {
            return false;
        }
        const size_t left = batch->size - offset;
        const size_t n = left < LINE_LIMIT ? left : LINE_LIMIT;
        const ssize_t written = write(STDOUT_FILENO, batch->data + offset, n);
        if (written < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        }
        if (written <= 0 || (size_t)written > n) {
            return false;
        }
        offset += (size_t)written;
    }
    return offset == batch->size;
}

int main(int argc, char *argv[])
{
    if (!handlers()) {
        return diagnostic("signal_error\n", 3);
    }
#ifdef PROBE_LAB
    probe_grant_t grant;
    if (!probe_lab_load(argc, argv, 'c', &grant)) {
        return diagnostic("grant_error\n", 2);
    }
    probe_config_t config = {.grant = &grant, .peer = grant.peer, .count = grant.count,
                             .timeout_ms = grant.timeout_ms};
#else
    probe_config_t config;
    if (!probe_client_args(argc, argv, &config)) {
        return diagnostic("argument_error\n", 2);
    }
#endif
    probe_clock_t clock;
    if (!probe_clock_start(&clock, UINT64_C(30000000000))) {
        return diagnostic("clock_error\n", 3);
    }
    probe_result_t rows[PROBE_MAX_COUNT];
    const char *error = probe_run(&config, &clock, &cancelled, rows);
    if (error) {
        return diagnostic(error, 3);
    }
    probe_summary_t summary;
    if (!probe_summarize(rows, config.count, config.count, config.timeout_ms, &summary)) {
        return diagnostic("batch_error\n", 3);
    }
#ifdef PROBE_LAB
    char identity[128];
    int length = snprintf(identity, sizeof identity,
        "\"link_id\":\"%s\",\"run_id\":\"%s\",\"batch_id\":\"%s\"",
        grant.link, grant.run, grant.batch);
    if (length <= 0 || (size_t)length >= sizeof identity) {
        return diagnostic("format_error\n", 3);
    }
    batch_t batch = {.identity = identity, .version = 2};
#else
    batch_t batch = {.identity = "\"link_id\":\"loopback\"", .version = 1};
#endif
    for (unsigned i = 0; i < config.count; ++i) {
        if (!append_probe(&batch, &rows[i])) {
            return diagnostic("format_error\n", 3);
        }
    }
    const bool complete = append_summary(&batch, &summary) && emit(&batch, &clock);
    if (close(STDOUT_FILENO) != 0 || !complete || !live(&clock)) {
        return diagnostic("output_error\n", 3);
    }
    return 0;
}
