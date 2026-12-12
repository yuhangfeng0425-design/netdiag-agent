#include "protocol_parser.h"

#include <string.h>

enum { ETHERNET_HEADER = 14, IPV4_MIN = 20 };

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)be16(p) << 16) | be16(p + 2);
}

/* Both lengths exclude IP options, Ethernet padding and declared FCS.
 * Inspect length fields as soon as available, but publish transport fields
 * only after the complete header (including any TCP options) fits. */
static packet_status_t parse_transport(const uint8_t *p, size_t captured,
                                       size_t declared, packet_fields_t *out)
{
    const packet_status_t status = captured < declared ? PACKET_TRUNCATED : PACKET_OK;
    switch (out->ip_proto) {
    case 6: { /* TCP */
        if (declared < 20) {
            return PACKET_MALFORMED;
        }
        if (captured < 13) {
            return PACKET_TRUNCATED;
        }
        const size_t offset = (p[12] >> 4) * 4U;
        if (offset < 20 || offset > declared) {
            return PACKET_MALFORMED;
        }
        if (captured < offset) {
            return PACKET_TRUNCATED;
        }
        out->tcp_seq = be32(p + 4);
        out->tcp_ack = be32(p + 8);
        out->tcp_flags = be16(p + 12) & 0x01ffU;
        if (status == PACKET_OK) {
            out->tcp_payload_len = (uint16_t)(declared - offset);
        }
        break;
    }
    case 17: {
        if (declared < 8) {
            return PACKET_MALFORMED;
        }
        if (captured < 6) {
            return PACKET_TRUNCATED;
        }
        const size_t length = be16(p + 4);
        if (length < 8 || length > declared) {
            return PACKET_MALFORMED;
        }
        /* RFC 9868 surplus area: do not interpret options or expose ports. */
        if (length < declared) {
            return captured < declared ? PACKET_TRUNCATED : PACKET_UNSUPPORTED;
        }
        if (captured < 8) {
            return PACKET_TRUNCATED;
        }
        break;
    }
    case 1: /* ICMPv4: require the first eight bytes, ignore embedded packets. */
        if (declared < 8) {
            return PACKET_MALFORMED;
        }
        if (captured < 8) {
            return PACKET_TRUNCATED;
        }
        out->icmp_type = p[0];
        out->icmp_code = p[1];
        out->has_transport = true;
        return status;
    default:
        return captured < declared ? PACKET_TRUNCATED : PACKET_UNSUPPORTED;
    }
    out->src_port = be16(p);
    out->dst_port = be16(p + 2);
    out->has_transport = true;
    return status;
}

static packet_status_t parse_ipv4(const uint8_t *ip, size_t captured,
                                  size_t original, packet_fields_t *out)
{
    if (original < IPV4_MIN) {
        return PACKET_MALFORMED;
    }
    if (captured == 0) {
        return PACKET_TRUNCATED;
    }
    const size_t ihl = (ip[0] & 15U) * 4U;
    if ((ip[0] >> 4) != 4 || ihl < IPV4_MIN || ihl > original) {
        return PACKET_MALFORMED;
    }
    if (captured < 4) {
        return PACKET_TRUNCATED;
    }
    const size_t total = be16(ip + 2);
    if (total < ihl) {
        return PACKET_MALFORMED;
    }
    /* RFC 791: only non-final fragments require eight-byte alignment.
     * DF also inhibits further fragmentation (RFC 6864), so it does not
     * invalidate an otherwise well-formed fragment. */
    const bool more = captured >= 7 && (ip[6] & 0x20U) != 0;
    const bool reserved = captured >= 7 && (ip[6] & 0x80U) != 0;
    const size_t offset = captured >= 8 ? (be16(ip + 6) & 0x1fffU) * 8U : 0;
    /* RFC 6274 section 3.7: without the first fragment, use this IHL
     * for the preliminary test. Total includes that header already. */
    const bool invalid = total > original || reserved ||
                         (more && (total - ihl) % 8 != 0) ||
                         offset > UINT16_MAX - total;
    if (captured < IPV4_MIN) {
        return invalid ? PACKET_MALFORMED : PACKET_TRUNCATED;
    }

    out->has_ipv4 = true;
    memcpy(out->src_ip, ip + 12, sizeof out->src_ip);
    memcpy(out->dst_ip, ip + 16, sizeof out->dst_ip);
    out->ip_id = be16(ip + 4);
    out->ip_proto = ip[9];
    out->fragment_offset = (uint16_t)offset;
    out->more_fragments = more;

    if (invalid) {
        return PACKET_MALFORMED;
    }
    if (captured < ihl) {
        return PACKET_TRUNCATED;
    }
    if (out->more_fragments || out->fragment_offset != 0) {
        return total > captured ? PACKET_TRUNCATED : PACKET_UNSUPPORTED;
    }
    const size_t end = captured < total ? captured : total;
    return parse_transport(ip + ihl, end - ihl, total - ihl, out);
}

packet_status_t parse_protocols(const pcap_global_header_t *header,
                                const pcap_record_t *record, packet_fields_t *out)
{
    *out = (packet_fields_t){0};
    const size_t fcs = header->fcs_known ? header->fcs_bytes : 0;
    if ((fcs != 0 && fcs != 4) || record->original_len < fcs + ETHERNET_HEADER) {
        return PACKET_MALFORMED;
    }
    /* The FCS starts at the end of the original frame, not the snapshot. */
    const size_t wire = record->original_len - fcs;
    const size_t captured = record->captured_len < wire ? record->captured_len : wire;
    if (captured < ETHERNET_HEADER) {
        return PACKET_TRUNCATED;
    }

    const uint8_t *eth = record->data;
    out->has_mac = true;
    memcpy(out->dst_mac, eth, sizeof out->dst_mac);
    memcpy(out->src_mac, eth + 6, sizeof out->src_mac);
    const uint16_t type = be16(eth + 12);
    if (type < 1536) {
        return PACKET_UNSUPPORTED;
    }
    out->ethertype = type;
    if (type != 0x0800) {
        return PACKET_UNSUPPORTED;
    }
    return parse_ipv4(eth + ETHERNET_HEADER, captured - ETHERNET_HEADER,
                      wire - ETHERNET_HEADER, out);
}
