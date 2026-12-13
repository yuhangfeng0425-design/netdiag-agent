#include "probe_wire.h"

#include <string.h>

static bool valid_fields(uint8_t kind, uint32_t seq)
{
    return (kind == PROBE_REQUEST || kind == PROBE_REPLY) && seq != 0;
}

bool probe_encode(uint8_t *dst, size_t capacity, const probe_message_t *msg)
{
    if (!dst || !msg || capacity < PROBE_WIRE_SIZE || !valid_fields(msg->kind, msg->seq)) {
        return false;
    }
    uint8_t wire[PROBE_WIRE_SIZE] = {
        'N', 'D', 'G', 'P', PROBE_VERSION, msg->kind, 0, 0,
        (uint8_t)(msg->seq >> 24), (uint8_t)(msg->seq >> 16),
        (uint8_t)(msg->seq >> 8), (uint8_t)msg->seq
    };
    memcpy(wire + 12, msg->nonce, PROBE_NONCE_SIZE);
    memcpy(dst, wire, sizeof wire);
    return true;
}

bool probe_decode(const uint8_t *src, size_t length, probe_message_t *out)
{
    if (!src || !out || length != PROBE_WIRE_SIZE || memcmp(src, "NDGP", 4) != 0 ||
        src[4] != PROBE_VERSION || src[6] != 0 || src[7] != 0) {
        return false;
    }
    const uint32_t seq = ((uint32_t)src[8] << 24) | ((uint32_t)src[9] << 16) |
                         ((uint32_t)src[10] << 8) | src[11];
    if (!valid_fields(src[5], seq)) {
        return false;
    }
    probe_message_t msg = {.kind = src[5], .seq = seq};
    memcpy(msg.nonce, src + 12, PROBE_NONCE_SIZE);
    *out = msg;
    return true;
}

bool probe_reply_matches(const probe_message_t *request, const probe_message_t *reply)
{
    return request && reply && request->kind == PROBE_REQUEST && reply->kind == PROBE_REPLY &&
           request->seq != 0 && request->seq == reply->seq &&
           memcmp(request->nonce, reply->nonce, PROBE_NONCE_SIZE) == 0;
}
