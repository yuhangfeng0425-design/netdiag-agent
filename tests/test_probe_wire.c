/* Test-only binary protocol, independent of the production wire layout. */
#include "probe_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void contracts(void)
{
    probe_message_t a = {.kind = 1, .seq = 1, .nonce = {0, 255, 7}};
    probe_message_t b = a;
    b.kind = 2;
    assert(!probe_reply_matches(NULL, &b) && !probe_reply_matches(&a, NULL));
    assert(probe_reply_matches(&a, &b));
    assert(!probe_reply_matches(&a, &a) && !probe_reply_matches(&b, &b));
    assert(!probe_reply_matches(&b, &a));
    b.seq++;
    assert(!probe_reply_matches(&a, &b));
    b.seq--;
    for (size_t i = 0; i < 12; ++i) {
        b.nonce[i] ^= 1;
        assert(!probe_reply_matches(&a, &b));
        b.nonce[i] ^= 1;
    }
    b.kind = 3;
    assert(!probe_reply_matches(&a, &b));
    b.kind = 2;
    a.kind = 3;
    assert(!probe_reply_matches(&a, &b));
    a.kind = 1;
    uint8_t dst[24] = {0}, zero[24] = {0};
    assert(!probe_encode(NULL, 24, &a) && !probe_encode(dst, 24, NULL));
    for (size_t i = 0; i < 24; ++i) {
        assert(!probe_encode(dst, i, &a));
    }
    a.seq = b.seq = 0;
    assert(!probe_reply_matches(&a, &b) && !probe_encode(dst, 24, &a));
    a.seq = UINT32_MAX;
    a.kind = 0;
    assert(!probe_encode(dst, 24, &a));
    a.kind = 255;
    assert(!probe_encode(dst, 24, &a));
    assert(memcmp(dst, zero, 24) == 0);
    a.kind = 1;
    assert(probe_encode(dst, 24, &a));
    assert(!probe_decode(dst, 24, NULL));
    memset(&b, 0, sizeof b);
    assert(!probe_decode(NULL, 24, &b) && !probe_decode(dst, SIZE_MAX, &b));
    assert(memcmp(&b, (uint8_t[sizeof b]){0}, sizeof b) == 0);

    /* Partial overlap in both directions, with a misaligned byte span. */
    union { probe_message_t msg; uint8_t bytes[26]; } u = {.msg = a};
    assert(probe_encode(u.bytes + 1, 24, &u.msg));
    assert(memcmp(u.bytes + 1, dst, 24) == 0);
    assert(probe_decode(u.bytes + 1, 24, &u.msg));
    assert(u.msg.kind == 1 && u.msg.seq == UINT32_MAX && !memcmp(u.msg.nonce, a.nonce, 12));
}

int main(void)
{
    contracts();
    int high;
    while ((high = getchar()) != EOF) {
        const int low = getchar();
        assert(low != EOF);
        const size_t n = (size_t)high * 256 + (size_t)low;
        _Alignas(uint32_t) uint8_t input[1025], output[32];
        assert(n <= 1024 && fread(input + 1, 1, n, stdin) == n);
        probe_message_t msg;
        memset(&msg, 0xa5, sizeof msg);
        uint8_t before[sizeof msg];
        memcpy(before, &msg, sizeof msg);
        if (!probe_decode(input + 1, n, &msg)) {
            assert(memcmp(before, &msg, sizeof msg) == 0);
            putchar(0);
            continue;
        }
        putchar(msg.kind);
        printf("%08x", (unsigned)msg.seq);
        fwrite(msg.nonce, 1, 12, stdout);
        memset(output, 0x5a, sizeof output);
        for (size_t i = 0; i < 2; ++i) {
            assert(probe_encode(output + 1, sizeof output - 1, &msg));
            assert(output[0] == 0x5a);
            for (size_t j = 25; j < sizeof output; ++j) {
                assert(output[j] == 0x5a);
            }
            fwrite(output + 1, 1, 24, stdout);
        }
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
