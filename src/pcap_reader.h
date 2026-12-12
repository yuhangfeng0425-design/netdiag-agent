#ifndef NETDIAG_PCAP_READER_H
#define NETDIAG_PCAP_READER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef enum { PCAP_LE, PCAP_BE } pcap_byte_order_t;
typedef enum { PCAP_US, PCAP_NS } pcap_ts_precision_t;

typedef struct {
    pcap_byte_order_t byte_order;
    pcap_ts_precision_t precision;
    uint16_t major;
    uint16_t minor;
    uint32_t snaplen;
    uint16_t linktype;
    bool fcs_known;
    uint8_t fcs_bytes; /* Meaningful only if fcs_known is true. */
} pcap_global_header_t;

typedef enum {
    PCAP_OK,
    PCAP_INVALID_ARGUMENT,
    PCAP_IO_ERROR,
    PCAP_EMPTY,
    PCAP_TRUNCATED_HEADER,
    PCAP_BAD_MAGIC,
    PCAP_UNSUPPORTED_PCAPNG,
    PCAP_UNSUPPORTED_VERSION,
    PCAP_INVALID_SNAPLEN,
    PCAP_INVALID_LINK_BITS,
    PCAP_UNSUPPORTED_LINKTYPE
} pcap_result_t;

/* Read at the start of a caller-owned binary stream. Success consumes 24
 * bytes. On failure, out is unchanged and the stream is not rewound. */
pcap_result_t pcap_read_global_header(FILE *stream, pcap_global_header_t *out);
const char *pcap_result_string(pcap_result_t result);

#endif
