/* Host-only checks using the signed prefix of the first node 7 history. */
#include "evidence.h"

#include <assert.h>
#include <string.h>

struct sample {
    size_t size;
    uint8_t bytes[8 + 14 + 388]; /* Largest handshake record. */
};

struct fixture {
    struct ipvx_observer obs;
    const struct ipvx_registry *registry;
    const struct ipvx_policy *policy;
};

enum expectation { ACCEPT, REJECT, BAD_SIGNATURE, FULL, BAD_TIME, BAD_POLICY };

static void check(struct fixture *f, const struct sample *s, enum expectation want)
{
    uint8_t before[sizeof f->obs], answer[201], saved[201];
    enum ipvx_check rc;

    memcpy(before, &f->obs, sizeof before);
    memset(answer, 0xa5, sizeof answer);
    memcpy(saved, answer, sizeof saved);
    rc = ipvx_checked_record(&f->obs, f->registry, f->policy, s->bytes, s->size, answer);
    if (want == ACCEPT) {
        assert(rc == IPVX_CHECK_OK && answer[0] == 1);
    } else {
        assert(rc != IPVX_CHECK_OK);
        assert(memcmp(before, &f->obs, sizeof before) == 0);
        assert(memcmp(saved, answer, sizeof saved) == 0);
        if (want == BAD_SIGNATURE) assert(rc == IPVX_CHECK_SIGNATURE);
        if (want == BAD_TIME) assert(rc == IPVX_CHECK_TIME);
        if (want == BAD_POLICY) assert(rc == IPVX_CHECK_POLICY);
        if (want == FULL) assert(rc == IPVX_CHECK_CAPACITY);
    }
}

static void stamp(struct sample *s, uint32_t us)
{
    s->bytes[0] = (uint8_t)(us >> 24);
    s->bytes[1] = (uint8_t)(us >> 16);
    s->bytes[2] = (uint8_t)(us >> 8);
    s->bytes[3] = (uint8_t)us;
}

void ipvx_test_evidence(const struct ipvx_registry *registry,
                        const struct ipvx_policy *policy,
                        const uint8_t *history, size_t length)
{
    struct fixture f, full;
    struct ipvx_registry other;
    struct sample records[5], bad;
    size_t i, at = 2;
    uint32_t us;

    memset(&f, 0, sizeof f);
    f.obs.node = 7;
    f.registry = registry;
    f.policy = policy;
    assert(length >= 2 && (history[0] * 256u + history[1]) >= 5);
    for (i = 0; i < 5; ++i) {
        struct sample *s = &records[i];
        assert(length - at >= 8);
        s->size = 8u + history[at + 6] * 256u + history[at + 7];
        assert(s->size <= sizeof s->bytes && s->size <= length - at);
        memcpy(s->bytes, history + at, s->size);
        at += s->size;
    }

    /* Boot, outbound HELLO on port 1, inbound HELLO on port 0. */
    check(&f, &records[1], REJECT);
    bad = records[0];
    bad.size = 7;
    check(&f, &bad, REJECT);
    check(&f, &records[0], ACCEPT);
    check(&f, &records[1], ACCEPT);
    bad = records[2];
    --bad.size;
    check(&f, &bad, REJECT);
    bad = records[2];
    bad.bytes[4] = 4;
    check(&f, &bad, REJECT);
    bad = records[2];
    bad.bytes[5] = 1; /* Peer 4 is on port 0. */
    check(&f, &bad, REJECT);
    bad.bytes[5] = 2;
    check(&f, &bad, REJECT);
    bad = records[2];
    stamp(&bad, 0);
    check(&f, &bad, REJECT);
    bad = records[2];
    bad.bytes[bad.size - 1] ^= 1;
    check(&f, &bad, BAD_SIGNATURE);

    f.registry = &other;
    other = *registry;
    memcpy(other.keys[4], registry->keys[13], 32);
    check(&f, &records[2], BAD_SIGNATURE);
    other = *registry;
    other.checkpoint[40] ^= 1;
    check(&f, &records[2], BAD_POLICY);
    f.registry = registry;

    /* Fresh entries must fail closed even when the oldest slot is occupied. */
    full = f;
    full.obs.ports[0].hello_count = IPVX_PROOFS;
    for (i = 0; i < IPVX_PROOFS; ++i) {
        full.obs.ports[0].hellos[i].initiator = 4;
        full.obs.ports[0].hellos[i].nonce[0] = (uint8_t)(i + 1);
    }
    check(&full, &records[2], FULL);
    check(&f, &records[2], ACCEPT);
    full = f;
    full.obs.ports[0].session_count = IPVX_PROOFS;
    for (i = 0; i < IPVX_PROOFS; ++i)
        full.obs.ports[0].sessions[i].sid[0] = (uint8_t)(i + 1);
    check(&full, &records[3], FULL);

    /* Each reply has its own inclusive deadline. Only local time changes. */
    us = f.obs.last_us;
    for (i = 3; i <= 4; ++i) {
        us += 5000000u;
        stamp(&records[i], us + 1);
        check(&f, &records[i], BAD_TIME);
        stamp(&records[i], us);
        check(&f, &records[i], ACCEPT);
        assert(f.obs.last_us == us);
    }
    bad = records[0];
    bad.bytes[4] = IPVX_LINK_RECOVER;
    stamp(&bad, us);
    check(&f, &bad, ACCEPT);
    check(&f, &bad, ACCEPT);
    assert(!ipvx_links_ready(&f.obs.device) && f.obs.ports[0].session_count == 1);
}
