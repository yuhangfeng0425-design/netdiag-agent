#ifndef NETDIAG_PROTOCOL_PARSER_H
#define NETDIAG_PROTOCOL_PARSER_H

#include "pcap_reader.h"

typedef enum {
    PACKET_OK, PACKET_UNSUPPORTED, PACKET_TRUNCATED, PACKET_MALFORMED
} packet_status_t;

typedef struct {
    bool has_mac;
    uint8_t src_mac[6], dst_mac[6];
    uint16_t ethertype; /* Zero when the type field is absent or below 1536. */
    bool has_ipv4;
    uint8_t src_ip[4], dst_ip[4];
    uint8_t ip_proto;
    uint16_t ip_id;
    uint16_t fragment_offset; /* Bytes */
    bool more_fragments;
    bool has_transport; /* Complete, validated header selected by ip_proto. */
    uint16_t src_port, dst_port;
    uint32_t tcp_seq, tcp_ack;
    uint16_t tcp_flags;
    uint16_t tcp_payload_len; /* Available only for PACKET_OK TCP. */
    uint8_t icmp_type, icmp_code;
} packet_fields_t;

/* Borrow a validated reader record for this call only. The result owns no
 * pointers. Unavailable groups are cleared even on a packet-level error. */
packet_status_t parse_protocols(const pcap_global_header_t *header,
                                const pcap_record_t *record, packet_fields_t *out);

#endif
