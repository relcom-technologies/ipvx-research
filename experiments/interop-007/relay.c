#include "relay.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/hmac.h>

enum {
    ETH = 14, HEADER = 64, NONCE = 12, TAG = 16, MAC = 32,
    OVERHEAD = ETH + HEADER + NONCE + TAG + MAC,
    CHUNK = 1280, BATCH = 8 * CHUNK, DIGEST = 32, KEY = 32, CONTEXT = 32,
    MAX_UNTIL = 190000000
};

struct ix_relay {
    uint8_t nodes[8], context[CONTEXT], keys[4][KEY];
    unsigned index;
    int closed;
    uint64_t last, deadline, hard_until, total;
    uint64_t first, next;  /* Batch start and first byte not yet forwarded. */
    uint64_t seq[2];       /* One input and one output for every accepted frame. */
};

typedef char check_instance_size[sizeof(ix_relay) <= 512 ? 1 : -1];

ix_relay *ix_new(unsigned lane, unsigned index, uint64_t total,
                 const uint8_t *nodes, const uint8_t *context, const uint8_t *keys)
{
    return ix_new_bounded(lane, index, total, nodes, context, keys, MAX_UNTIL);
}

ix_relay *ix_new_bounded(unsigned lane, unsigned index, uint64_t total,
                         const uint8_t *nodes, const uint8_t *context, const uint8_t *keys,
                         uint64_t hard_until)
{
    const uint8_t zero[32] = {0};
    uint64_t seen = 0;
    if (!nodes || !context || !keys || lane > 1 || index < 1 || index > 6 ||
        !total || total > 1000000000 || !hard_until || hard_until > MAX_UNTIL ||
        !((nodes[0] == 1 && nodes[7] == 2) || (nodes[0] == 2 && nodes[7] == 1)) ||
        CRYPTO_memcmp(context, zero, CONTEXT) == 0)
        return NULL;

    for (unsigned i = 0; i < 8; ++i) {
        if (!nodes[i] || nodes[i] > 42)
            return NULL;
        uint64_t bit = UINT64_C(1) << nodes[i];
        if (seen & bit)
            return NULL;
        seen |= bit;
    }
    for (unsigned i = 0; i < 4; ++i) {
        if (CRYPTO_memcmp(keys + i * KEY, zero, KEY) == 0)
            return NULL;
        for (unsigned j = 0; j < i; ++j)
            if (CRYPTO_memcmp(keys + i * KEY, keys + j * KEY, KEY) == 0)
                return NULL;
    }

    ix_relay *r = calloc(1, sizeof *r);
    if (!r)
        return NULL;
    memcpy(r->nodes, nodes, sizeof r->nodes);
    memcpy(r->context, context, sizeof r->context);
    memcpy(r->keys, keys, sizeof r->keys);
    r->index = index;
    r->total = total;
    r->hard_until = hard_until;
    r->first = lane ? UINT64_MAX : 0;  /* The alternate learns its start on ingress. */
    r->seq[0] = r->seq[1] = 1;
    return r;
}

void ix_free(ix_relay *r)
{
    if (r) {
        OPENSSL_cleanse(r, sizeof *r);
        free(r);
    }
}

static int fail(ix_relay *r)
{
    if (r)
        r->closed = 1;
    return 0;
}

int ix_grant(ix_relay *r, uint64_t now, uint64_t until)
{
    if (!r || r->closed || now < r->last || now >= until ||
        until > r->hard_until || until - now > 4500000 ||
        until <= r->deadline || (r->deadline && now >= r->deadline))
        return fail(r);

    r->deadline = until;
    r->last = now;
    return 1;
}

int ix_current(const ix_relay *r, uint64_t now)
{
    return r && !r->closed && now >= r->last && now < r->deadline && now < r->hard_until;
}

static uint64_t read64(const uint8_t *p)
{
    uint64_t n = 0;
    for (unsigned i = 0; i < 8; ++i)
        n = (n << 8) | p[i];
    return n;
}

static void write64(uint8_t *p, uint64_t n)
{
    for (unsigned i = 8; i > 0; --i) {
        p[i - 1] = (uint8_t)n;
        n >>= 8;
    }
}

static int link_mac(const uint8_t *key, const uint8_t *frame, size_t len, uint8_t *mac)
{
    unsigned n = 0;
    return HMAC(EVP_sha256(), key, KEY, frame, len, mac, &n) && n == MAC;
}

static int overlap(const uint8_t *input, const uint8_t *output, size_t size)
{
    uintptr_t a = (uintptr_t)input, b = (uintptr_t)output;
    return (a < b ? b - a : a - b) < size;
}

int ix_frame(ix_relay *r, unsigned side, uint64_t now,
             const uint8_t *input, size_t size, uint8_t *output, size_t capacity)
{
    if (!ix_current(r, now) || side > 1 || !input || !output ||
        size < OVERHEAD || size > OVERHEAD + CHUNK || capacity < size ||
        overlap(input, output, size))
        return fail(r);

    const unsigned i = r->index;
    const unsigned hop = side ? 6 - i : i - 1;
    const uint8_t eth[ETH] = {
        2, 0, 0, 0, 0, r->nodes[i],
        2, 0, 0, 0, 0, r->nodes[side ? i + 1 : i - 1], 0x88, 0xb6
    };
    const uint8_t *h = input + ETH;
    uint8_t mac[EVP_MAX_MD_SIZE];
    if (memcmp(input, eth, ETH) ||
        !link_mac(r->keys[2 * side], input, size - MAC, mac) ||
        CRYPTO_memcmp(mac, input + size - MAC, MAC) ||
        memcmp(h, "IXB2", 4) || h[4] != side + 1 || h[5] != hop ||
        memcmp(h + 8, r->context, CONTEXT) || read64(h + 56) != r->seq[side])
        return fail(r);

    /* A final ACK leaves first == total, so no further first can match. */
    const uint64_t first = read64(h + 40);
    if (first >= r->total || first % BATCH ||
        (r->first != UINT64_MAX && first != r->first))
        return fail(r);
    const uint64_t next = r->first == UINT64_MAX ? first : r->next;
    const uint64_t end = first + BATCH < r->total ? first + BATCH : r->total;
    const unsigned count = (unsigned)((end - first + CHUNK - 1) / CHUNK);
    if (h[6] != 0 || h[7] != count || read64(h + 48) != next ||
        side != (unsigned)(next == end))
        return fail(r);

    const size_t payload = side ? (end == r->total ? DIGEST : 0)
                                : (next + CHUNK <= end ? CHUNK : (size_t)(end - next));
    if (size != OVERHEAD + payload)
        return fail(r);

    /* Stage the complete frame so even a failed outbound MAC leaves output intact. */
    uint8_t frame[OVERHEAD + CHUNK];
    memcpy(frame, input, size - MAC);
    frame[5] = r->nodes[side ? i - 1 : i + 1];
    frame[11] = r->nodes[i];
    frame[ETH + 5] = (uint8_t)(hop + 1);
    write64(frame + ETH + 56, r->seq[side]);
    if (!link_mac(r->keys[2 * side + 1], frame, size - MAC, mac))
        return fail(r);
    memcpy(frame + size - MAC, mac, MAC);
    memcpy(output, frame, size);

    r->first = side ? end : first;
    r->next = side ? end : next + payload;
    ++r->seq[side];
    r->last = now;
    return 1;
}
