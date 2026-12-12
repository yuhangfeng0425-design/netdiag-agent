#define _POSIX_C_SOURCE 200809L
#include "pcap_reader.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { INPUT_ERROR = 2, RUNTIME_ERROR = 3 };

static int open_input(const char *path, FILE **input)
{
    /* Check the opened descriptor, without waiting for a FIFO writer. */
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        switch (errno) {
        case ENOENT: case ENOTDIR: case EACCES: case EPERM:
        case ELOOP: case ENAMETOOLONG: case ENXIO: case ENODEV:
            return INPUT_ERROR;
        default:
            return RUNTIME_ERROR;
        }
    }
    struct stat info;
    if (fstat(fd, &info) < 0) {
        close(fd);
        return RUNTIME_ERROR;
    }
    if (!S_ISREG(info.st_mode)) {
        close(fd);
        return INPUT_ERROR;
    }
    *input = fdopen(fd, "rb");
    if (*input == NULL) {
        close(fd);
        return RUNTIME_ERROR;
    }
    return 0;
}

static int reader_error(pcap_result_t result)
{
    fprintf(stderr, "%s\n", pcap_result_string(result));
    switch (result) {
    case PCAP_IO_ERROR:
    case PCAP_ALLOCATION_FAILED:
    case PCAP_INVALID_ARGUMENT: /* An internal API contract violation. */
        return RUNTIME_ERROR;
    default:
        return INPUT_ERROR;
    }
}

/* S1.3 emits container metadata only. No packet bytes enter the formatter. */
static bool write_record(uint64_t id, const pcap_record_t *record)
{
    const int written = fprintf(stdout,
        "{\"schema_version\":1,\"packet_id\":%" PRIu64 ",\"ts_ns\":%" PRIu64
        ",\"captured_len\":%" PRIu32 ",\"original_len\":%" PRIu32
        ",\"src_mac\":null,\"dst_mac\":null,\"ethertype\":null"
        ",\"src_ip\":null,\"dst_ip\":null,\"ip_proto\":null,\"ip_id\":null"
        ",\"fragment_offset\":null,\"more_fragments\":null"
        ",\"src_port\":null,\"dst_port\":null"
        ",\"tcp_seq\":null,\"tcp_ack\":null,\"tcp_flags\":null"
        ",\"tcp_payload_len\":null,\"icmp_type\":null,\"icmp_code\":null"
        ",\"parse_status\":\"unsupported\"}\n",
        id, record->ts_ns, record->captured_len, record->original_len);
    return written >= 0 && !ferror(stdout);
}

static int parse_file(FILE *input)
{
    pcap_global_header_t header;
    pcap_result_t result = pcap_read_global_header(input, &header);
    if (result != PCAP_OK) {
        return reader_error(result);
    }

    uint64_t id = 0;
    pcap_record_t record = {0};
    while ((result = pcap_read_record(input, &header, &record)) == PCAP_OK) {
        if (id == UINT64_MAX) {
            pcap_record_free(&record);
            fputs("packet id overflow\n", stderr);
            return RUNTIME_ERROR;
        }
        const bool ok = write_record(++id, &record);
        pcap_record_free(&record);
        if (!ok) {
            return RUNTIME_ERROR;
        }
    }
    return result == PCAP_EOF ? 0 : reader_error(result);
}

int main(int argc, char **argv)
{
    if (argc != 3 || strcmp(argv[1], "--input") != 0 ||
        argv[2][0] == '\0' || strcmp(argv[2], "--input") == 0) {
        fputs("usage: packet_parser --input FILE\n", stderr);
        return INPUT_ERROR;
    }
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        fputs("cannot configure SIGPIPE\n", stderr);
        return RUNTIME_ERROR;
    }

    FILE *input = NULL;
    int status = open_input(argv[2], &input);
    if (status != 0) {
        fputs(status == INPUT_ERROR ? "invalid input file\n" : "input open error\n",
              stderr);
        return status;
    }

    status = parse_file(input);
    if (fclose(input) != 0) {
        fputs("input close error\n", stderr);
        status = RUNTIME_ERROR;
    }
    /* A delayed write error can surface even after a successful flush. */
    const bool flush_failed = fflush(stdout) != 0 || ferror(stdout);
    if (fclose(stdout) != 0 || flush_failed) {
        fputs("output error\n", stderr);
        status = RUNTIME_ERROR;
    }
    return status;
}
