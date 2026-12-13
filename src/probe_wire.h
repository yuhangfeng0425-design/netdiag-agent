#ifndef NETDIAG_PROBE_WIRE_H
#define NETDIAG_PROBE_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    PROBE_WIRE_SIZE = 24,
    PROBE_NONCE_SIZE = 12,
    PROBE_VERSION = 1,
    PROBE_REQUEST = 1,
    PROBE_REPLY = 2
};

typedef struct {
    uint8_t kind;
    uint32_t seq;
    uint8_t nonce[PROBE_NONCE_SIZE];
} probe_message_t;

/* Byte buffers may be unaligned and overlap a valid, aligned message object.
 * All input is consumed before writing. Failure leaves output unchanged.
 * Encode writes exactly PROBE_WIRE_SIZE bytes. Decode requires that exact size. */
bool probe_encode(uint8_t *dst, size_t capacity, const probe_message_t *msg);
bool probe_decode(const uint8_t *src, size_t length, probe_message_t *out);

/* Correlation only. The caller checks the peer and timing separately. */
bool probe_reply_matches(const probe_message_t *request, const probe_message_t *reply);

#endif
