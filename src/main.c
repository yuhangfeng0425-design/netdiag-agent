#define _POSIX_C_SOURCE 200809L
#include "pcap_reader.h"
#include "protocol_parser.h"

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

static const char *status_name(packet_status_t status)
{
    switch (status) {
    case PACKET_OK: return "ok";
    case PACKET_UNSUPPORTED: return "unsupported";
    case PACKET_TRUNCATED: return "truncated";
    case PACKET_MALFORMED: return "malformed";
    }
    return "malformed";
}

static bool write_mac(const uint8_t mac[6])
{
    return fprintf(stdout, "\"%02x:%02x:%02x:%02x:%02x:%02x\"",
                   mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]) >= 0;
}

static bool write_ip(const uint8_t ip[4])
{
    return fprintf(stdout, "\"%u.%u.%u.%u\"", ip[0], ip[1], ip[2], ip[3]) >= 0;
}

static bool write_network(const packet_fields_t *p)
{
    if (p->has_mac) {
        if (fputs(",\"src_mac\":", stdout) < 0 || !write_mac(p->src_mac) ||
            fputs(",\"dst_mac\":", stdout) < 0 || !write_mac(p->dst_mac)) {
            return false;
        }
    } else if (fputs(",\"src_mac\":null,\"dst_mac\":null", stdout) < 0) {
        return false;
    }
    if (p->ethertype != 0) {
        if (fprintf(stdout, ",\"ethertype\":%u", p->ethertype) < 0) {
            return false;
        }
    } else if (fputs(",\"ethertype\":null", stdout) < 0) {
        return false;
    }
    if (!p->has_ipv4) {
        return fputs(",\"src_ip\":null,\"dst_ip\":null,\"ip_proto\":null,\"ip_id\":null"
                     ",\"fragment_offset\":null,\"more_fragments\":null", stdout) >= 0;
    }
    return fputs(",\"src_ip\":", stdout) >= 0 && write_ip(p->src_ip) &&
           fputs(",\"dst_ip\":", stdout) >= 0 && write_ip(p->dst_ip) &&
           fprintf(stdout, ",\"ip_proto\":%u,\"ip_id\":%u,\"fragment_offset\":%u"
                           ",\"more_fragments\":%s", p->ip_proto, p->ip_id,
                   p->fragment_offset, p->more_fragments ? "true" : "false") >= 0;
}

static bool write_number(const char *key, bool present, uint32_t value)
{
    return present ? fprintf(stdout, ",\"%s\":%" PRIu32, key, value) >= 0
                   : fprintf(stdout, ",\"%s\":null", key) >= 0;
}

static bool write_transport(const packet_fields_t *p, packet_status_t status)
{
    const bool tcp = p->has_transport && p->ip_proto == 6;
    const bool icmp = p->has_transport && p->ip_proto == 1;
    const bool ports = tcp || (p->has_transport && p->ip_proto == 17);
    return write_number("src_port", ports, p->src_port) &&
           write_number("dst_port", ports, p->dst_port) &&
           write_number("tcp_seq", tcp, p->tcp_seq) &&
           write_number("tcp_ack", tcp, p->tcp_ack) &&
           write_number("tcp_flags", tcp, p->tcp_flags) &&
           write_number("tcp_payload_len", tcp && status == PACKET_OK, p->tcp_payload_len) &&
           write_number("icmp_type", icmp, p->icmp_type) &&
           write_number("icmp_code", icmp, p->icmp_code);
}

static bool write_record(uint64_t id, const pcap_record_t *record,
                         const packet_fields_t *fields, packet_status_t status)
{
    return fprintf(stdout,
        "{\"schema_version\":1,\"packet_id\":%" PRIu64 ",\"ts_ns\":%" PRIu64
        ",\"captured_len\":%" PRIu32 ",\"original_len\":%" PRIu32,
        id, record->ts_ns, record->captured_len, record->original_len) >= 0 &&
        write_network(fields) && write_transport(fields, status) &&
        fprintf(stdout, ",\"parse_status\":\"%s\"}\n", status_name(status)) >= 0 &&
        !ferror(stdout);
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
        packet_fields_t fields;
        const packet_status_t status = parse_protocols(&header, &record, &fields);
        const bool ok = write_record(++id, &record, &fields, status);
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
