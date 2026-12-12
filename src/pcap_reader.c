#include "pcap_reader.h"

#include <stdlib.h>

enum { GLOBAL_HEADER_SIZE = 24, RECORD_HEADER_SIZE = 16, LINKTYPE_ETHERNET = 1 };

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

static pcap_result_t read_exact(FILE *stream, uint8_t *dst, size_t size,
                                pcap_result_t empty, pcap_result_t partial)
{
    const size_t count = fread(dst, 1, size, stream);
    if (ferror(stream)) {
        return PCAP_IO_ERROR;
    }
    if (count == size) {
        return PCAP_OK;
    }
    if (!feof(stream)) {
        return PCAP_IO_ERROR;
    }
    return count == 0 ? empty : partial;
}

pcap_result_t pcap_read_global_header(FILE *stream, pcap_global_header_t *out)
{
    if (stream == NULL || out == NULL) {
        return PCAP_INVALID_ARGUMENT;
    }

    uint8_t raw[GLOBAL_HEADER_SIZE];
    pcap_result_t result = read_exact(stream, raw, sizeof raw, PCAP_EMPTY,
                                      PCAP_TRUNCATED_HEADER);
    if (result != PCAP_OK) {
        return result;
    }

    pcap_global_header_t h = {0};
    result = detect_pcap_magic(raw, &h);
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

static pcap_result_t decode_timestamp(uint32_t seconds, uint32_t fraction,
                                      pcap_ts_precision_t precision, uint64_t *ns)
{
    const uint64_t ns_per_second = UINT64_C(1000000000);
    const uint64_t scale = precision == PCAP_US ? 1000U : 1U;
    const uint64_t subsecond = fraction * scale;
    if (subsecond >= ns_per_second ||
        seconds > (UINT64_MAX - subsecond) / ns_per_second) {
        return PCAP_INVALID_TIMESTAMP;
    }
    *ns = seconds * ns_per_second + subsecond;
    return PCAP_OK;
}

void pcap_record_free(pcap_record_t *record)
{
    if (record != NULL) {
        free(record->data);
        *record = (pcap_record_t){0};
    }
}

pcap_result_t pcap_read_record(FILE *stream, const pcap_global_header_t *header,
                               pcap_record_t *out)
{
    if (stream == NULL || header == NULL || out == NULL || out->data != NULL ||
        (header->byte_order != PCAP_LE && header->byte_order != PCAP_BE) ||
        (header->precision != PCAP_US && header->precision != PCAP_NS) ||
        header->snaplen == 0) {
        return PCAP_INVALID_ARGUMENT;
    }

    uint8_t raw[RECORD_HEADER_SIZE];
    pcap_result_t result = read_exact(stream, raw, sizeof raw, PCAP_EOF,
                                      PCAP_TRUNCATED_RECORD_HEADER);
    if (result != PCAP_OK) {
        return result;
    }

    const pcap_byte_order_t order = header->byte_order;
    pcap_record_t record = {0};
    result = decode_timestamp(read_u32(raw, order), read_u32(raw + 4, order),
                              header->precision, &record.ts_ns);
    if (result != PCAP_OK) {
        return result;
    }
    record.captured_len = read_u32(raw + 8, order);
    record.original_len = read_u32(raw + 12, order);
    if (record.captured_len > PCAP_MAX_CAPTURED_LEN) {
        return PCAP_RECORD_TOO_LARGE;
    }
    if (record.captured_len > header->snaplen ||
        record.captured_len > record.original_len) {
        return PCAP_INVALID_LENGTHS;
    }

    if (record.captured_len != 0) {
        record.data = malloc(record.captured_len);
        if (record.data == NULL) {
            return PCAP_ALLOCATION_FAILED;
        }
        result = read_exact(stream, record.data, record.captured_len,
                            PCAP_TRUNCATED_RECORD_DATA, PCAP_TRUNCATED_RECORD_DATA);
        if (result != PCAP_OK) {
            pcap_record_free(&record);
            return result;
        }
    }
    *out = record;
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
    case PCAP_EOF: return "eof";
    case PCAP_TRUNCATED_RECORD_HEADER: return "truncated record header";
    case PCAP_TRUNCATED_RECORD_DATA: return "truncated record data";
    case PCAP_INVALID_TIMESTAMP: return "invalid timestamp";
    case PCAP_INVALID_LENGTHS: return "invalid record lengths";
    case PCAP_RECORD_TOO_LARGE: return "record too large";
    case PCAP_ALLOCATION_FAILED: return "allocation failed";
    }
    return "unknown error";
}
