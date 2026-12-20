/* Offline port v1, one serialized instance per process. Keep the two
 * original sources unchanged for their published source-only archive.
 * Build them here as one translation unit for access to private buffers
 * and the peer signature check on an unknown pre-restart session. */
#include "portable.c"
#include "evidence.c"
#include "active_frames.h"

extern int bind_identity(uint8_t seed[32], const uint8_t expected[32]);

enum { FAIL, OK, PREFER, HOLD, SUPERSEDED, POLICY_DENIED, AUTH_FAILED };
enum { COLD, STARTING, RUNNING, STOPPED };
static unsigned phase, failure, out_length, out_peer;
static uint8_t seed[32], nonce[32], output[1514];
static uint32_t started, clock_us, last_hello, credits;

uintptr_t active_area(unsigned index)
{
    switch (index) {
    case 0: return (uintptr_t)roster;
    case 1: return (uintptr_t)(record + 8);
    case 2: return (uintptr_t)output;
    case 3: return (uintptr_t)seed;
    case 4: return (uintptr_t)nonce;
    case 5: return (uintptr_t)registry.checkpoint;
    default: return 0;
    }
}

unsigned attr(unsigned index)
{
    const struct ipvx_links *d = &observer.device;
    if (index == 5)
        return failure;
    if (phase != RUNNING)
        return 0;
    switch (index) {
    case 0: return ipvx_links_ready(d);
    case 1: return !d->owed_kind && !d->ports[0].pending.expected && !d->ports[1].pending.expected;
    case 2: return ipvx_links_probes(d);
    case 3: return out_length;
    case 4: return out_peer;
    case 6: return credits;
    default: return 0;
    }
}

static unsigned stop(unsigned code)
{
    phase = STOPPED;
    failure = code;
    clear_bytes(seed, sizeof seed);
    return FAIL;
}

static uint8_t peer(unsigned port)
{
    return observer.node == 7 ? (port ? 13 : 4) : (port ? 19 : 7);
}

/* One boot per instance. At most 63 timers per port and 200 admitted
 * peer HELLOs per device in [0, 200 s). The queue sends one CHALLENGE
 * per HELLO. Enforce both budgets independently even for other inputs.
 * No eviction. The passive observer's slots are scratch space here. */
enum { HISTORY_LIMIT = 2 * 63 + 200 };
struct greeting {
    uint32_t us;
    uint8_t port, initiator, value[32];
};
struct exchange {
    uint32_t us;
    uint16_t greeting;
    uint8_t sid[32], value[32];
};
static struct greeting greetings[HISTORY_LIMIT];
static struct exchange exchanges[HISTORY_LIMIT];
static unsigned greeting_count, exchange_count;

/* Project the exact lookups of evidence.c into the reader's work area.
 * HELLO checks for a duplicate. Both replies require the initiating
 * HELLO. CHALLENGE rejects either a known SID or a responder nonce
 * reused by that responder. CONFIRM and traffic look up the SID alone
 * for the session proof. Only a prior verified entry supplies bytes. */
static unsigned prepare(unsigned port, const struct ipvx_view *v)
{
    struct ipvx_port_proofs *p = &observer.ports[port];
    const uint8_t *first = ipvx_initiator_nonce(v);
    unsigned i, index = HISTORY_LIMIT;
    p->hello_count = p->session_count = 0;
    if (first) {
        uint8_t initiator = nft(v->nodes[0]);
        for (i = 0; i < greeting_count; ++i) {
            const struct greeting *g = &greetings[i];
            if (g->port == port && g->initiator == initiator && same(g->value, first, 32)) {
                struct ipvx_hello_proof *h = &p->hellos[p->hello_count++];
                h->us = g->us;
                h->initiator = g->initiator;
                put(h->nonce, g->value, 32);
                index = i;
                break;
            }
        }
    }
    if (!v->session)
        return index;
    for (i = 0; i < exchange_count; ++i) {
        const struct exchange *x = &exchanges[i];
        const struct greeting *g = &greetings[x->greeting];
        uint8_t responder;
        struct ipvx_session_proof *s;
        if (g->port != port)
            continue;
        responder = g->initiator == observer.node ? peer(port) : observer.node;
        if (!same(x->sid, v->session, 32) &&
            !(v->kind == IPVX_CHALLENGE && responder == nft(v->nodes[1]) &&
              same(x->value, v->nodes[0] + 112, 32)))
            continue;
        s = &p->sessions[p->session_count++];
        s->us = x->us;
        put(s->sid, x->sid, 32);
        ipvx_transcript(&registry, &policy, g->initiator, responder,
                        g->value, x->value, s->transcript);
        break;
    }
    return index;
}

static enum ipvx_check apply(uint8_t op, uint8_t arg, size_t length)
{
    struct ipvx_view v;
    const struct ipvx_port_proofs *p;
    enum ipvx_check result;
    unsigned index;
    record[0] = (uint8_t)(clock_us >> 24);
    record[1] = (uint8_t)(clock_us >> 16);
    record[2] = (uint8_t)(clock_us >> 8);
    record[3] = (uint8_t)clock_us;
    record[4] = op;
    record[5] = arg;
    record[6] = (uint8_t)(length >> 8);
    record[7] = (uint8_t)length;
    if (op == IPVX_LINK_BOOT || op == IPVX_LINK_RECOVER)
        return ipvx_checked_record(&observer, &registry, &policy, record, 8 + length, answer);

    if (arg > 1 || ipvx_parse(record + 8, length, registry.profile, &v) != IPVX_PARSED ||
        v.kind == IPVX_ERROR)
        return IPVX_CHECK_FORMAT;
    index = prepare(arg, &v);
    if ((v.kind == IPVX_HELLO && greeting_count >= HISTORY_LIMIT) ||
        (v.kind == IPVX_CHALLENGE && exchange_count >= HISTORY_LIMIT))
        return IPVX_CHECK_CAPACITY;
    result = ipvx_checked_record(&observer, &registry, &policy, record, 8 + length, answer);
    if (result != IPVX_CHECK_OK)
        return result;

    /* The reader just appended a verified proof, including on an
     * authenticated but superseded attempt. The link still makes its
     * own decision. A refused check above leaves both tables unchanged. */
    p = &observer.ports[arg];
    if (v.kind == IPVX_HELLO) {
        const struct ipvx_hello_proof *h = &p->hellos[p->hello_count - 1];
        struct greeting *g = &greetings[greeting_count++];
        g->us = h->us;
        g->port = arg;
        g->initiator = h->initiator;
        put(g->value, h->nonce, 32);
    } else if (v.kind == IPVX_CHALLENGE) {
        const struct ipvx_session_proof *s = &p->sessions[p->session_count - 1];
        struct exchange *x;
        if (index >= greeting_count)
            return IPVX_CHECK_PROOF;
        x = &exchanges[exchange_count++];
        x->us = s->us;
        x->greeting = (uint16_t)index;
        put(x->sid, s->sid, 32);
        put(x->value, s->transcript + 112, 32);
    }
    return IPVX_CHECK_OK;
}

unsigned boot(unsigned node, unsigned recovering, uint32_t us)
{
    uint8_t preferred = node == 7 ? 2 : 0;
    if (phase != COLD || recovering > 1 || us / 1000000 >= 200 ||
        provision() != IPVX_CHECK_OK || reset(node) != IPVX_CHECK_OK ||
        !bind_identity(seed, registry.keys[node]))
        return stop(1);
    started = clock_us = us;
    last_hello = UINT32_MAX;
    credits = 32000000;
    /* A fresh process has no earlier proofs. Initialize the observer
     * first, then select recovery semantics for the volatile device. */
    if (apply(IPVX_LINK_BOOT, preferred, 0) != IPVX_CHECK_OK ||
        (recovering && apply(IPVX_LINK_RECOVER, preferred, 0) != IPVX_CHECK_OK))
        return stop(2);
    phase = STARTING;
    return OK;
}

static unsigned send_frame(unsigned port, uint8_t kind, size_t length)
{
    const struct ipvx_link *p = &observer.device.ports[port];
    uint64_t sequence = 0;
    size_t size;
    enum ipvx_check status;
    if (kind >= IPVX_ROUTE) {
        if (!(p->flags & IPVX_LINK_INSTALLED) || p->sent == UINT64_MAX)
            return stop(3);
        sequence = p->sent + 1;
    }
    out_peer = peer(port);
    size = ipvx_emit(&registry, &policy, observer.node, (uint8_t)out_peer, kind,
                     length ? record + 8 : NULL, length, nonce, p->session, sequence,
                     EPOCH + clock_us / 1000000, output);
    if (!size || size > sizeof output)
        return stop(10 + kind);
    put(record + 8, output, size);
    status = apply(IPVX_LINK_TX, (uint8_t)port, size);
    if (status != IPVX_CHECK_OK || answer[0] != IPVX_LINK_OK || observer.device.owed_kind)
        return stop(100 + 10 * status + answer[0]);
    out_length = (unsigned)size;
    return OK;
}

/* On restart an old ROUTE can have no matching transcript. Verify the
 * neighbour's signature for the refusal, without saving a proof or
 * admitting the path. check_frame has already checked the MACs, peer,
 * profile, policy, checkpoint and length before traffic requested proof. */
static int stale_route(unsigned port, size_t length, const struct ipvx_view *v)
{
    struct evidence e;
    const struct ipvx_link *p = &observer.device.ports[port];
    if (!observer.device.recovering || v->kind != IPVX_ROUTE ||
        ((p->flags & IPVX_LINK_INSTALLED) && !(p->flags & IPVX_LINK_PROVISIONAL)) ||
        same(p->session, v->session, 32) || nft(v->nodes[0]) != peer(port) ||
        length < 58 + 64)
        return 0;
    e.registry = &registry;
    e.header = record + 8 + 14;
    return signature(&e, peer(port), "route-link", record + 8 + 58, length - 58 - 64,
                     record + 8 + length - 64);
}

/* Only distinguish a local deadline after reply() authenticated the
 * packet and found its predecessor. The fixed absolute expiry is checked
 * before signature verification, so it must be ruled out explicitly.
 * step() guarantees monotonic times before epoch + 200 seconds. */
static int elapsed(unsigned port, const struct ipvx_view *v)
{
    const struct ipvx_port_proofs *proofs = &observer.ports[port];
    const uint8_t *body = record + 8 + 58;
    unsigned i;
    if (number(body + 240, 8) != EPOCH + 200)
        return 0;
    if (v->kind == IPVX_CHALLENGE) {
        for (i = 0; i < proofs->hello_count; ++i) {
            const struct ipvx_hello_proof *h = &proofs->hellos[i];
            if (h->initiator == observer.node && same(h->nonce, body + 80, 32))
                return clock_us >= h->us && clock_us - h->us > WINDOW_US;
        }
    } else {
        const struct ipvx_session_proof *s = find_session(proofs, v->session);
        return s && same(s->transcript, body, 248) && clock_us >= s->us &&
               clock_us - s->us > WINDOW_US;
    }
    return 0;
}

static unsigned receive_frame(unsigned port, size_t length)
{
    struct ipvx_view v;
    struct ipvx_links *d = &observer.device;
    enum ipvx_check status;
    uint8_t kind;
    if (ipvx_parse(record + 8, length, registry.profile, &v) != IPVX_PARSED ||
        v.kind == IPVX_ERROR)
        return stop(4);
    kind = v.kind;
    if (kind <= IPVX_ROUTE) {
        if (credits < 1000000)
            return stop(5);
        credits -= 1000000;
    }
    if (kind == IPVX_HELLO && last_hello != UINT32_MAX && clock_us - last_hello < 1000000) {
        struct evidence e;
        e.us = clock_us;
        e.now = EPOCH + clock_us / 1000000;
        e.sender = peer(port);
        e.receiver = observer.node;
        e.registry = &registry;
        e.policy = &policy;
        prepare(port, &v);
        if (check_frame(&e, &observer.ports[port], record + 8, length) != IPVX_CHECK_OK)
            return stop(6);
        return POLICY_DENIED;
    }
    status = apply(IPVX_LINK_RX, (uint8_t)port, length);
    if (kind == IPVX_CHALLENGE || kind == IPVX_CONFIRM) {
        if (status == IPVX_CHECK_SIGNATURE)
            return AUTH_FAILED;
        if (status == IPVX_CHECK_TIME && elapsed(port, &v))
            return SUPERSEDED;
    }
    if (status == IPVX_CHECK_PROOF && stale_route(port, length, &v))
        return AUTH_FAILED;
    if (status != IPVX_CHECK_OK)
        return stop(200 + status);
    if (kind == IPVX_HELLO)
        last_hello = clock_us;
    switch (answer[0]) {
    case IPVX_LINK_PREFER: return PREFER;
    case IPVX_LINK_HOLD: return HOLD;
    case IPVX_LINK_SUPERSEDED: return SUPERSEDED;
    case IPVX_LINK_RETURN: return OK;
    case IPVX_LINK_WRONG_SESSION:
        return stale_route(port, length, &v) ? AUTH_FAILED : stop(7);
    case IPVX_LINK_OK: break;
    default: return stop(300 + answer[0]);
    }
    if (d->owed_kind)
        return send_frame(port, d->owed_kind, d->owed_kind == IPVX_ROUTE ? 0 : length);
    if (kind == IPVX_CONFIRM)
        return OK;
    if (kind == IPVX_ROUTE) {
        uint8_t origin = nft(v.nodes[v.node_count - 1]);
        if (origin != port + 1)
            return stop(8);
    } else if (kind != IPVX_DATA && kind != IPVX_RECEIPT) {
        return stop(9);
    }
    return send_frame(1 - port, kind, length);
}

unsigned step(unsigned op, unsigned port, uint32_t us, unsigned length)
{
    uint64_t available;
    uint32_t age, first;
    out_length = out_peer = 0;
    if (phase == STARTING && !op && !port && us == started && !length) {
        phase = RUNNING;
        return OK;
    }
    if (phase != RUNNING || port > 1 || us < clock_us || us / 1000000 >= 200)
        return stop(20);
    available = credits + (uint64_t)(us - clock_us) * 16;
    credits = available < 32000000 ? (uint32_t)available : 32000000;
    clock_us = us;
    if (op == 1 && !length) {
        age = us - started;
        first = observer.device.recovering ? 400000 : 100000;
        if (age < first || (age - first) % 3200000 || !(attr(2) & (1u << port)))
            return stop(21);
        return send_frame(port, IPVX_HELLO, 0);
    }
    if (op == 2 && length >= 14 && length <= 1514)
        return receive_frame(port, length);
    return stop(22);
}
