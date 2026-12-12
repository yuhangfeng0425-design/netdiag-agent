/* Linux test driver. GNU extensions are confined to fault injection here. */
#define _GNU_SOURCE
#include "pcap_reader.h"

#ifdef NDEBUG
#error "Record tests require assertions enabled"
#endif
#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static bool fail_allocation;

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
    if (fail_allocation) {
        fail_allocation = false;
        return NULL;
    }
    return __real_malloc(size);
}

/* Convert the end of a synthetic input to an I/O error, including mid-read. */
static ssize_t fail_at_end(void *cookie, char *buf, size_t size)
{
    const size_t n = fread(buf, 1, size, cookie);
    if (n == 0) {
        errno = EIO;
        return -1;
    }
    return (ssize_t)n;
}

static void check_empty(const pcap_record_t *record)
{
    assert(record->data == NULL && record->ts_ns == 0);
    assert(record->captured_len == 0 && record->original_len == 0);
}

static void check_records(FILE *stream, bool oom)
{
    pcap_global_header_t header;
    pcap_record_t record = {0};
    assert(pcap_read_global_header(stream, &header) == PCAP_OK);
    assert(pcap_read_record(NULL, &header, &record) == PCAP_INVALID_ARGUMENT);
    assert(pcap_read_record(stream, NULL, &record) == PCAP_INVALID_ARGUMENT);
    assert(pcap_read_record(stream, &header, NULL) == PCAP_INVALID_ARGUMENT);
    pcap_global_header_t invalid = header;
    invalid.precision = (pcap_ts_precision_t)2;
    assert(pcap_read_record(stream, &invalid, &record) == PCAP_INVALID_ARGUMENT);
    invalid = header;
    invalid.byte_order = (pcap_byte_order_t)2;
    assert(pcap_read_record(stream, &invalid, &record) == PCAP_INVALID_ARGUMENT);
    invalid = header;
    invalid.snaplen = 0;
    assert(pcap_read_record(stream, &invalid, &record) == PCAP_INVALID_ARGUMENT);
    check_empty(&record);
    fail_allocation = oom;
    for (;;) {
        const pcap_result_t result = pcap_read_record(stream, &header, &record);
        if (result != PCAP_OK) {
            check_empty(&record);
            assert(!fail_allocation);
            if (result == PCAP_EOF) {
                assert(feof(stream) && !ferror(stream));
                assert(pcap_read_record(stream, &header, &record) == PCAP_EOF);
            } else if (result == PCAP_IO_ERROR) {
                assert(ferror(stream));
            }
            puts(pcap_result_string(result));
            break;
        }
        assert(record.captured_len <= 1048576U);
        assert((record.data == NULL) == (record.captured_len == 0));
        if (record.data != NULL) {
            /* An outstanding allocation must not be lost or consume input. */
            assert(pcap_read_record(stream, &header, &record) == PCAP_INVALID_ARGUMENT);
        }
        for (uint32_t i = 0; i < record.captured_len; ++i) {
            assert(record.data[i] == i % 251U);
        }
        printf("%" PRIu64 " %" PRIu32 " %" PRIu32 "\n",
               record.ts_ns, record.captured_len, record.original_len);
        pcap_record_free(&record);
        check_empty(&record);
    }
    pcap_record_free(&record);
    pcap_record_free(&record);
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    FILE *input = fopen(argv[1], "rb");
    assert(input != NULL);
    FILE *stream = input;
    if (strcmp(argv[2], "io") == 0) {
        const cookie_io_functions_t ops = {.read = fail_at_end};
        stream = fopencookie(input, "r", ops);
        assert(stream != NULL);
    }
    check_records(stream, strcmp(argv[2], "oom") == 0);
    if (stream != input) {
        assert(fclose(stream) == 0);
    }
    return fclose(input) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
