/* Test-only adapter. Its exit status reports test harness failures. */
#include "pcap_reader.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static int check_stream(FILE *stream)
{
    pcap_global_header_t header;
    unsigned char before[sizeof header];
    memset(&header, 0xa5, sizeof header);
    memcpy(before, &header, sizeof header);

    if (pcap_read_global_header(NULL, &header) != PCAP_INVALID_ARGUMENT ||
        pcap_read_global_header(stream, NULL) != PCAP_INVALID_ARGUMENT) {
        return EXIT_FAILURE;
    }

    const pcap_result_t result = pcap_read_global_header(stream, &header);
    if (result != PCAP_OK) {
        if (memcmp(before, &header, sizeof header) != 0 ||
            (result == PCAP_IO_ERROR && !ferror(stream))) {
            return EXIT_FAILURE;
        }
        puts(pcap_result_string(result));
        return EXIT_SUCCESS;
    }

    const long offset = ftell(stream);
    const int next = fgetc(stream);
    if (ferror(stream)) {
        return EXIT_FAILURE;
    }
    const char *order = header.byte_order == PCAP_LE ? "le" :
                        header.byte_order == PCAP_BE ? "be" : "invalid";
    const char *unit = header.precision == PCAP_US ? "us" :
                       header.precision == PCAP_NS ? "ns" : "invalid";
    printf("%s %s %s %" PRIu16 " %" PRIu16 " %" PRIu32 " %" PRIu16
           " %d %" PRIu8 " %ld %d\n",
           pcap_result_string(result), order, unit, header.major, header.minor,
           header.snaplen, header.linktype, header.fcs_known, header.fcs_bytes,
           offset, next);
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        return EXIT_FAILURE;
    }
    FILE *stream = fopen(argv[1], "rb");
    if (stream == NULL) {
        return EXIT_FAILURE;
    }
    const int status = check_stream(stream);
    return fclose(stream) == 0 ? status : EXIT_FAILURE;
}
