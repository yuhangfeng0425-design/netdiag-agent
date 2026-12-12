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

#define PCAP_MAX_CAPTURED_LEN UINT32_C(1048576)

typedef struct {
    uint64_t ts_ns;
    uint32_t captured_len;
    uint32_t original_len;
    uint8_t *data;
} pcap_record_t;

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
    PCAP_UNSUPPORTED_LINKTYPE,
    PCAP_EOF,
    PCAP_TRUNCATED_RECORD_HEADER,
    PCAP_TRUNCATED_RECORD_DATA,
    PCAP_INVALID_TIMESTAMP,
    PCAP_INVALID_LENGTHS,
    PCAP_RECORD_TOO_LARGE,
    PCAP_ALLOCATION_FAILED
} pcap_result_t;

/* Read at the start of a caller-owned binary stream. Success consumes 24
 * bytes. On failure, out is unchanged and the stream is not rewound. */
pcap_result_t pcap_read_global_header(FILE *stream, pcap_global_header_t *out);

/* Pass the validated header from this stream and an initially zeroed record.
 * PCAP_OK transfers ownership of data (NULL for zero captured bytes) to out.
 * captured_len < original_len denotes a shortened capture, still PCAP_OK.
 * Call pcap_record_free before reuse. Do not copy owning records by value.
 * PCAP_EOF means clean end at a record boundary. Any other non-OK result
 * terminates parsing. On non-OK, out is unchanged; the stream is not rewound. */
pcap_result_t pcap_read_record(FILE *stream, const pcap_global_header_t *header,
                               pcap_record_t *out);
/* Free the owned bytes and reset the record. Safe to repeat. */
void pcap_record_free(pcap_record_t *record);

const char *pcap_result_string(pcap_result_t result);

#endif
