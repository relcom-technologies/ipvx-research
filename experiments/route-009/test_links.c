/* Host-only unit tests. Synthetic frames cover structural decoding and
 * local transitions. They carry no real signatures or credentials. */
#include "link.h"
#include <assert.h>
#include <string.h>

static struct ipvx_links links;
static uint8_t record[4 + 14 + 528], out[201];

/* Build just the fields used by the decoder and the two-port controller.
 * Reuse the same input buffer so pending bindings must survive a rewrite. */
static uint8_t *frame(uint8_t kind, unsigned size)
{
    uint8_t *header = record + 4 + 14;
    memset(record, 0, sizeof record);
    record[2] = (uint8_t)((14 + size) >> 8);
    record[3] = (uint8_t)(14 + size);
    memcpy(header - 2, "\x88\xb5" "BCP0", 6);
    header[5] = 2;
    header[6] = kind;
    header[8] = (uint8_t)(size >> 8);
    header[9] = (uint8_t)size;
    memcpy(header + 12, links.profile, 32);
    return header + 44;
}

static void hello(uint8_t nonce)
{
    frame(IPVX_HELLO, 268)[40 + 31] = nonce;
}

static void reply(uint8_t kind, uint8_t nonce, uint8_t session)
{
    uint8_t *body = frame(kind, 388);
    body[80 + 31] = nonce;
    body[248 + 31] = session;
}

static void route(unsigned nodes, uint8_t session, uint64_t sequence)
{
    uint8_t *body = frame(IPVX_ROUTE, 240 + 144 * nodes);
    unsigned i;
    body[31] = session;
    for (i = 0; i < 8; ++i)
        body[32 + i] = (uint8_t)(sequence >> (56 - 8 * i));
    body[168] = (uint8_t)nodes;
    body[172 + 31] = 7;
    if (nodes == 2)
        body[172 + 40 + 31] = 4;
}

static void expect(uint8_t op, uint8_t arg, uint8_t code)
{
    uint8_t before[sizeof links];
    memcpy(before, &links, sizeof links);
    record[0] = op;
    record[1] = arg;
    if (op == IPVX_LINK_BOOT || op == IPVX_LINK_RECOVER)
        record[2] = record[3] = 0;
    memset(out, 255, sizeof out);
    ipvx_links_record(&links, record, out);
    assert(out[0] == code);
    if (code != 1 && code != 5 && code != 7)
        assert(memcmp(before, &links, sizeof links) == 0);
}

static void test_refusals_and_reset(void)
{
    const uint8_t reset[201] = {1, 0, 3};
    expect(IPVX_LINK_BOOT, 1, 1);
    hello(9);
    expect(IPVX_LINK_DENIED, 0, 0);
    expect(IPVX_LINK_TX, 2, 0);
    expect(IPVX_LINK_TX, 1, 0);
    record[4 + 14 + 12 + 31] ^= 1;
    expect(IPVX_LINK_TX, 0, 0);
    hello(9);
    --record[3];
    expect(IPVX_LINK_TX, 0, 0);
    hello(9);
    expect(IPVX_LINK_TX, 0, 1);
    reply(IPVX_CHALLENGE, 8, 1);
    expect(IPVX_LINK_RX, 0, 2);
    reply(IPVX_CHALLENGE, 9, 1);
    expect(IPVX_LINK_RX, 0, 1);
    assert(out[3] == IPVX_CONFIRM && out[36] == 1 && out[37] == IPVX_CHALLENGE);
    reply(IPVX_CONFIRM, 8, 1);
    expect(IPVX_LINK_TX, 0, 0);
    reply(IPVX_CONFIRM, 9, 2);
    expect(IPVX_LINK_TX, 0, 0);
    expect(IPVX_LINK_RECOVER, 1, 1);
    assert(memcmp(out, reset, sizeof reset) == 0 && links.profile[31] == 42);
}

static void test_recovery_and_sequences(void)
{
    uint8_t second[82];
    expect(IPVX_LINK_RECOVER, 1, 1);
    hello(10);
    expect(IPVX_LINK_TX, 0, 1);
    hello(13);
    expect(IPVX_LINK_RX, 0, 6);
    reply(IPVX_CHALLENGE, 10, 1);
    expect(IPVX_LINK_RX, 0, 1);
    reply(IPVX_CONFIRM, 10, 1);
    expect(IPVX_LINK_TX, 0, 1);
    route(1, 1, 2);
    expect(IPVX_LINK_RX, 0, 0);
    route(1, 1, 1);
    expect(IPVX_LINK_RX, 0, 7);
    expect(IPVX_LINK_RX, 0, 4);
    route(2, 1, 3);
    expect(IPVX_LINK_RX, 0, 5);
    assert(out[1] == 0 && out[2] == 2 && out[118] == 3);

    hello(11);
    expect(IPVX_LINK_RX, 1, 1);
    reply(IPVX_CHALLENGE, 11, 2);
    expect(IPVX_LINK_TX, 1, 1);
    assert(out[2] == 0 && out[119 + 65] == IPVX_LINK_ANSWERED);
    reply(IPVX_CONFIRM, 11, 2);
    expect(IPVX_LINK_RX, 1, 1);
    assert(out[1] == 1 && out[3] == IPVX_ROUTE && out[4] == 1);
    route(1, 2, 1);
    expect(IPVX_LINK_TX, 0, 0);
    route(1, 1, 2);
    expect(IPVX_LINK_TX, 1, 0);
    route(1, 2, 2);
    expect(IPVX_LINK_TX, 1, 4);
    route(1, 2, 1);
    expect(IPVX_LINK_TX, 1, 1);
    expect(IPVX_LINK_TX, 1, 0);
    route(2, 2, UINT64_C(0x0102030405060708));
    expect(IPVX_LINK_RX, 1, 1);
    assert(memcmp(out + 119 + 74, "\x01\x02\x03\x04\x05\x06\x07\x08", 8) == 0);
    memcpy(second, out + 119, sizeof second);

    /* Seed only the send counter to reach its last transition directly. */
    links.ports[0].sent = UINT64_MAX - 1;
    route(2, 2, UINT64_MAX);
    expect(IPVX_LINK_RX, 0, 3);
    route(2, 1, UINT64_MAX);
    expect(IPVX_LINK_RX, 0, 1);
    expect(IPVX_LINK_TX, 0, 1);
    route(2, 1, 0);
    expect(IPVX_LINK_TX, 0, 4);
    expect(IPVX_LINK_RX, 0, 4);

    hello(12);
    expect(IPVX_LINK_RX, 0, 1);
    reply(IPVX_CHALLENGE, 12, 3);
    expect(IPVX_LINK_TX, 0, 1);
    reply(IPVX_CONFIRM, 12, 3);
    expect(IPVX_LINK_RX, 0, 1);
    assert(links.ports[0].sent == 0 && links.ports[0].received == 0);
    assert(memcmp(second, out + 119, sizeof second) == 0);
}

int main(void)
{
    links.profile[31] = 42;
    test_refusals_and_reset();
    test_recovery_and_sequences();
    return 0;
}
