#include "pcap_reader.h"

enum { GLOBAL_HEADER_SIZE = 24, LINKTYPE_ETHERNET = 1 };

static uint16_t read_u16(const uint8_t *p, pcap_byte_order_t order)
{
    const uint32_t high = order == PCAP_BE ? p[0] : p[1];
    const uint32_t low = order == PCAP_BE ? p[1] : p[0];
    return (uint16_t)((high << 8) | low);
}

static uint32_t read_u32(const uint8_t *p, pcap_byte_order_t order)
{
    const uint32_t first = read_u16(p, order);
    const uint32_t second = read_u16(p + 2, order);
    return order == PCAP_BE ? (first << 16) | second : (second << 16) | first;
}

static pcap_result_t detect_pcap_magic(const uint8_t *raw, pcap_global_header_t *h)
{
    /* A fixed big-endian read represents the four bytes in file order. */
    switch (read_u32(raw, PCAP_BE)) {
    case 0xd4c3b2a1U:
        h->byte_order = PCAP_LE;
        h->precision = PCAP_US;
        break;
    case 0xa1b2c3d4U:
        h->byte_order = PCAP_BE;
        h->precision = PCAP_US;
        break;
    case 0x4d3cb2a1U:
        h->byte_order = PCAP_LE;
        h->precision = PCAP_NS;
        break;
    case 0xa1b23c4dU:
        h->byte_order = PCAP_BE;
        h->precision = PCAP_NS;
        break;
    case 0x0a0d0d0aU:
        return PCAP_UNSUPPORTED_PCAPNG;
    default:
        return PCAP_BAD_MAGIC;
    }
    return PCAP_OK;
}

pcap_result_t pcap_read_global_header(FILE *stream, pcap_global_header_t *out)
{
    if (stream == NULL || out == NULL) {
        return PCAP_INVALID_ARGUMENT;
    }

    uint8_t raw[GLOBAL_HEADER_SIZE];
    const size_t count = fread(raw, 1, sizeof raw, stream);
    if (ferror(stream)) {
        return PCAP_IO_ERROR;
    }
    if (count != sizeof raw) {
        if (!feof(stream)) {
            return PCAP_IO_ERROR;
        }
        return count == 0 ? PCAP_EMPTY : PCAP_TRUNCATED_HEADER;
    }

    pcap_global_header_t h = {0};
    const pcap_result_t result = detect_pcap_magic(raw, &h);
    if (result != PCAP_OK) {
        return result;
    }
    h.major = read_u16(raw + 4, h.byte_order);
    h.minor = read_u16(raw + 6, h.byte_order);
    if (h.major != 2 || h.minor != 4) {
        return PCAP_UNSUPPORTED_VERSION;
    }

    /* draft-ietf-opsawg-pcap-08 section 4: ignore legacy words at 8 and 12.
     * SnapLen is metadata, never an allocation size or a resource limit. */
    h.snaplen = read_u32(raw + 16, h.byte_order);
    if (h.snaplen == 0) {
        return PCAP_INVALID_SNAPLEN;
    }

    const uint32_t link = read_u32(raw + 20, h.byte_order);
    /* From most to least significant: FCS words (4), R (1), P (1),
     * Reserved3 (10), LinkType (16). Reject nonzero R or Reserved3. */
    if ((link & 0x0bff0000U) != 0) {
        return PCAP_INVALID_LINK_BITS;
    }
    h.linktype = (uint16_t)(link & 0xffffU);
    if (h.linktype != LINKTYPE_ETHERNET) {
        return PCAP_UNSUPPORTED_LINKTYPE;
    }
    h.fcs_known = (link & 0x04000000U) != 0;
    if (h.fcs_known) {
        h.fcs_bytes = (uint8_t)((link >> 28) * 2U);
    }

    *out = h;
    return PCAP_OK;
}

const char *pcap_result_string(pcap_result_t result)
{
    switch (result) {
    case PCAP_OK: return "ok";
    case PCAP_INVALID_ARGUMENT: return "invalid argument";
    case PCAP_IO_ERROR: return "read error";
    case PCAP_EMPTY: return "empty file";
    case PCAP_TRUNCATED_HEADER: return "truncated global header";
    case PCAP_BAD_MAGIC: return "invalid magic";
    case PCAP_UNSUPPORTED_PCAPNG: return "unsupported pcapng";
    case PCAP_UNSUPPORTED_VERSION: return "unsupported version";
    case PCAP_INVALID_SNAPLEN: return "invalid snaplen";
    case PCAP_INVALID_LINK_BITS: return "invalid link reserved bits";
    case PCAP_UNSUPPORTED_LINKTYPE: return "unsupported linktype";
    }
    return "unknown error";
}
