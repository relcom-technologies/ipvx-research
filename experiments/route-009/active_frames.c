/* Offline BCP 0.2 transmit builder. The caller separately verifies each
 * input and checks the resulting candidate before committing the send. */
#include "active_frames.h"

enum { ETH = 14, HEADER = 44, BODY = ETH + HEADER, HOP = 208, SIGNATURE = 64 };
static const uint8_t broadcast[6] = {255, 255, 255, 255, 255, 255};

static size_t append(uint8_t *to, const uint8_t *from, size_t count)
{
    size_t i;
    for (i = 0; i < count; ++i)
        to[i] = from[i];
    return count;
}

static int matches(const uint8_t *a, const uint8_t *b, size_t count)
{
    while (count--)
        if (*a++ != *b++)
            return 0;
    return 1;
}

static int nonzero(const uint8_t *p)
{
    unsigned i;
    if (p)
        for (i = 0; i < 32; ++i)
            if (p[i])
                return 1;
    return 0;
}

static void write64(uint8_t *p, uint64_t value)
{
    unsigned i = 8;
    while (i) {
        p[--i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint8_t identifier(const uint8_t *p)
{
    unsigned i;
    for (i = 0; i < 31; ++i)
        if (p[i])
            return 0;
    return p[31] <= IPVX_NODES ? p[31] : 0;
}

static const uint8_t *rule(const struct ipvx_policy *p, uint8_t from, uint8_t to)
{
    unsigned i;
    for (i = 0; i < IPVX_EDGES; ++i)
        if (p->edges[i].from == from && p->edges[i].to == to)
            return p->edges[i].rule;
    return NULL;
}

/* All labels below are fixed literals. Each signed wire image omits
 * at least the final 64-byte signature, leaving space for the domain. */
static size_t begin(uint8_t *message, const char *label)
{
    static const uint8_t prefix[] = "IPvX-BCP/0.2/";
    size_t n = append(message, prefix, sizeof prefix - 1);
    while (*label)
        message[n++] = (uint8_t)*label++;
    message[n++] = 0;
    return n;
}

/* Recheck the input shape and port direction before borrowing any span.
 * Signature, policy authorization and time checks belong to evidence.c. */
static int incoming(const struct ipvx_registry *r, const struct ipvx_policy *p,
                    uint8_t node, uint8_t peer, uint8_t kind, const uint8_t *input,
                    size_t length, struct ipvx_view *v)
{
    uint8_t sender;
    unsigned i;
    if (length > 1514 || ipvx_parse(input, length, r->profile, v) != IPVX_PARSED ||
        !v->checkpoint || !matches(v->checkpoint, r->checkpoint, 80))
        return 0;
    if (kind == IPVX_CHALLENGE) {
        if (v->kind != IPVX_HELLO || identifier(v->nodes[0]) != peer)
            return 0;
        sender = peer;
    } else if (kind == IPVX_CONFIRM) {
        if (v->kind != IPVX_CHALLENGE || identifier(v->nodes[0]) != node ||
            identifier(v->nodes[1]) != peer)
            return 0;
        sender = peer;
    } else if (kind == IPVX_ROUTE) {
        /* Direct proofs are consumed locally. Leave room for one more node. */
        if (v->kind != IPVX_ROUTE || v->node_count < 2 || v->node_count >= 8)
            return 0;
        for (i = 0; i < v->node_count; ++i) {
            uint8_t id = identifier(v->nodes[i]);
            if (!id || id == node || id == peer)
                return 0;
        }
        sender = identifier(v->nodes[0]);
    } else {
        if (kind < IPVX_DATA || v->kind != kind || v->hop + 2 >= v->node_count ||
            identifier(v->nodes[v->hop + 1]) != node ||
            identifier(v->nodes[v->hop + 2]) != peer)
            return 0;
        sender = identifier(v->nodes[v->hop]);
    }
    return sender && rule(p, node, sender) &&
           matches(input + 6, p->nodes[sender].mac, 6) &&
           matches(input, v->kind == IPVX_HELLO ? broadcast : p->nodes[node].mac, 6);
}

void ipvx_transcript(const struct ipvx_registry *r, const struct ipvx_policy *p,
                     uint8_t initiator, uint8_t responder, const uint8_t first[32],
                     const uint8_t second[32], uint8_t b[248])
{
    unsigned i;
    for (i = 0; i < 248; ++i)
        b[i] = 0;
    b[31] = initiator;
    b[63] = responder;
    write64(b + 64, 1);
    write64(b + 72, 1);
    append(b + 80, first, 32);
    append(b + 112, second, 32);
    append(b + 144, p->nodes[initiator].mac, 6);
    append(b + 150, p->nodes[responder].mac, 6);
    append(b + 156, r->checkpoint, 80);
    b[236] = p->nodes[initiator].roles;
    b[237] = p->nodes[responder].roles;
    write64(b + 240, UINT32_C(2000000200));
}

static int challenge(const struct ipvx_registry *r, const struct ipvx_policy *p,
                     uint8_t node, uint8_t peer, const struct ipvx_view *v,
                     const uint8_t *nonce, uint8_t *b, uint8_t *msg)
{
    size_t n;
    ipvx_transcript(r, p, peer, node, ipvx_initiator_nonce(v), nonce, b);
    n = begin(msg, "session");
    n += append(msg + n, r->profile, 32);
    n += append(msg + n, b, 248);
    return ipvx_sha256(msg, n, b + 248) == 1 && nonzero(b + 248);
}

/* A direct return starts a new one-node path. Otherwise prepend exactly
 * one node, its outgoing edge to the advertiser and one suffix signature. */
static int announce(const struct ipvx_registry *r, const struct ipvx_policy *p,
                    uint8_t node, const struct ipvx_view *old, const uint8_t *nonce,
                    uint32_t now, uint8_t *b, uint8_t *msg)
{
    unsigned suffix = old ? old->node_count : 0;
    uint8_t *nodes = b + 172, *edges = nodes + 40 * (suffix + 1);
    uint8_t *signatures = edges + 40 * suffix;
    size_t n;
    b[168] = (uint8_t)(suffix + 1);
    nodes[31] = node;
    write64(nodes + 32, 1);
    if (old) {
        const uint8_t *old_edges = old->nodes[0] + 40 * suffix;
        const uint8_t *old_signatures = old_edges + 40 * (suffix - 1);
        const uint8_t *first = rule(p, node, identifier(old->nodes[0]));
        if (!first)
            return 0;
        append(b + 40, old->checkpoint, 128);
        append(nodes + 40, old->nodes[0], 40 * suffix);
        append(edges, first, 32);
        write64(edges + 32, 1);
        append(edges + 40, old_edges, 40 * (suffix - 1));
        append(signatures + 64, old_signatures, 64 * suffix);
    } else {
        append(b + 40, r->checkpoint, 80);
        append(b + 120, nonce, 32);
        write64(b + 152, now);
        write64(b + 160, (uint64_t)now + 2);
    }
    n = begin(msg, "route-node");
    n += append(msg + n, r->profile, 32);
    n += append(msg + n, b + 40, 129); /* Through path count, excluding reserved bytes. */
    n += append(msg + n, nodes, (size_t)(signatures - nodes));
    return ipvx_sign(msg, n, signatures) == 1;
}

size_t ipvx_emit(const struct ipvx_registry *registry, const struct ipvx_policy *policy,
                 uint8_t node, uint8_t peer, uint8_t kind,
                 const uint8_t *input, size_t length, const uint8_t nonce[32],
                 const uint8_t sid[32], uint64_t sequence, uint32_t now,
                 uint8_t out[1514])
{
    static const uint8_t prefix[] = {0x88, 0xb5, 'B', 'C', 'P', '0', 0, 2};
    static const char *const labels[] = {
        NULL, "hello", "challenge", "confirm", "route-link", "hop", "hop"
    };
    struct ipvx_view view;
    uint8_t frame[1514], msg[1500], *b = frame + BODY, *signed_part = b;
    size_t size, n, i;

    if (!registry || !policy || !out || !node || node > IPVX_NODES ||
        !peer || peer > IPVX_NODES || peer == node ||
        policy->nodes[node].roles != 2 || policy->nodes[peer].roles != 2 ||
        !rule(policy, node, peer) || !rule(policy, peer, node) ||
        kind < IPVX_HELLO || kind > IPVX_RECEIPT)
        return 0;
    if (input) {
        if (!incoming(registry, policy, node, peer, kind, input, length, &view))
            return 0;
    } else if (length || (kind != IPVX_HELLO && kind != IPVX_ROUTE)) {
        return 0;
    }
    if ((!input || kind == IPVX_CHALLENGE) && !nonzero(nonce))
        return 0;
    if (kind >= IPVX_ROUTE && (!nonzero(sid) || !sequence || (!input && sequence != 1)))
        return 0;

    if (kind == IPVX_HELLO)
        size = ETH + 268;
    else if (kind <= IPVX_CONFIRM)
        size = ETH + 388;
    else if (kind == IPVX_ROUTE)
        size = ETH + 240 + 144 * (input ? view.node_count + 1 : 1);
    else
        size = length;
    if (size > sizeof frame || size < BODY + SIGNATURE)
        return 0;
    for (i = 0; i < size; ++i)
        frame[i] = 0;
    append(frame, kind == IPVX_HELLO ? broadcast : policy->nodes[peer].mac, 6);
    append(frame + 6, policy->nodes[node].mac, 6);
    append(frame + 12, prefix, sizeof prefix);
    frame[20] = kind;
    frame[22] = (uint8_t)((size - ETH) >> 8);
    frame[23] = (uint8_t)(size - ETH);
    append(frame + 26, registry->profile, 32);

    if (kind == IPVX_HELLO) {
        b[31] = node;
        write64(b + 32, 1);
        append(b + 40, nonce, 32);
        append(b + 72, registry->checkpoint, 80);
        b[152] = policy->nodes[node].roles;
        append(b + 154, policy->nodes[node].mac, 6);
    } else if (kind == IPVX_CHALLENGE) {
        if (!challenge(registry, policy, node, peer, &view, nonce, b, msg))
            return 0;
    } else if (kind == IPVX_CONFIRM) {
        append(b, input + BODY, 280); /* Exact checked transcript and session ID. */
    } else if (kind == IPVX_ROUTE) {
        append(b, sid, 32);
        write64(b + 32, sequence);
        if (!announce(registry, policy, node, input ? &view : NULL, nonce, now, b, msg))
            return 0;
    } else {
        /* Preserve the complete header, immutable bytes and verified digest. */
        signed_part = frame + size - HOP;
        append(frame + ETH, input + ETH, size - ETH - HOP);
        append(signed_part, sid, 32);
        write64(signed_part + 32, sequence);
        signed_part[40] = (uint8_t)(view.hop + 1);
        append(signed_part + 48, view.session + 48, 32);
        signed_part[111] = node;
        signed_part[143] = peer;
    }
    n = begin(msg, labels[kind]);
    n += append(msg + n, frame + ETH, HEADER);
    n += append(msg + n, signed_part, (size_t)(frame + size - SIGNATURE - signed_part));
    if (ipvx_sign(msg, n, frame + size - SIGNATURE) != 1)
        return 0;
    append(out, frame, size);
    return size;
}
