/* Offline checks on borrowed Ethernet records. Only the observer keeps
 * evidence of prior exchanges. No archived entry installs a device link. */
#include "evidence.h"

#define EPOCH UINT32_C(2000000000)
#define WINDOW_US UINT32_C(5000000)

/* The largest signed wire prefix omits a 64-byte signature. Even the
 * longest domain fits in that space. A suffix input uses at most 785 bytes. */
struct evidence {
    const struct ipvx_registry *registry;
    const struct ipvx_policy *policy;
    const uint8_t *header, *body;
    struct ipvx_view view;
    uint32_t us, now;
    uint8_t sender, receiver;
    uint8_t msg[1500];
};

static int same(const uint8_t *a, const uint8_t *b, size_t n)
{
    while (n--)
        if (*a++ != *b++)
            return 0;
    return 1;
}

static int empty(const uint8_t *p, size_t n)
{
    while (n--)
        if (*p++)
            return 0;
    return 1;
}

static size_t put(uint8_t *dst, const uint8_t *src, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i)
        dst[i] = src[i];
    return n;
}

static uint64_t number(const uint8_t *p, unsigned width)
{
    uint64_t x = 0;
    while (width--)
        x = (x << 8) | *p++;
    return x;
}

/* Zero denotes an invalid 256-bit registry identifier. */
static uint8_t nft(const uint8_t *p)
{
    return empty(p, 31) && p[31] <= IPVX_NODES ? p[31] : 0;
}

static size_t domain(uint8_t *dst, const char *label)
{
    static const uint8_t prefix[] = "IPvX-BCP/0.2/";
    size_t n = put(dst, prefix, sizeof prefix - 1);
    while (*label)
        dst[n++] = (uint8_t)*label++;
    dst[n++] = 0;
    return n;
}

static int signature(struct evidence *e, uint8_t signer, const char *label,
                     const uint8_t *body, size_t length, const uint8_t *sig)
{
    size_t n = domain(e->msg, label);
    n += put(e->msg + n, e->header, 44);
    n += put(e->msg + n, body, length);
    return ipvx_verify(e->registry->keys[signer], sig, e->msg, n) == 1;
}

static int hashed(const uint8_t *data, size_t n, const uint8_t *expected)
{
    uint8_t value[32];
    return ipvx_sha256(data, n, value) == 1 && same(value, expected, 32);
}

/* The caller compiled the fixed active policy. A path also has to match
 * the rule bytes and version for the requested direction. */
static int edge(const struct ipvx_policy *p, uint8_t a, uint8_t b,
                const uint8_t *rule)
{
    unsigned i;
    for (i = 0; i < IPVX_EDGES; ++i)
        if (p->edges[i].from == a && p->edges[i].to == b)
            return !rule || (same(rule, p->edges[i].rule, 32) &&
                             number(rule + 32, 8) == 1);
    return 0;
}

static const struct ipvx_session_proof *find_session(
    const struct ipvx_port_proofs *port, const uint8_t *sid)
{
    unsigned i;
    for (i = 0; i < port->session_count; ++i)
        if (same(port->sessions[i].sid, sid, 32))
            return &port->sessions[i];
    return NULL;
}

static enum ipvx_check hello(struct evidence *e, const struct ipvx_port_proofs *p)
{
    const struct ipvx_registration *node = &e->policy->nodes[e->sender];
    const uint8_t *b = e->body;
    unsigned i;
    if (nft(b) != e->sender || !same(b + 154, node->mac, 6))
        return IPVX_CHECK_LINK;
    if (number(b + 32, 8) != 1 || b[152] != node->roles)
        return IPVX_CHECK_POLICY;
    if (empty(b + 40, 32))
        return IPVX_CHECK_PROOF;
    for (i = 0; i < p->hello_count; ++i)
        if (p->hellos[i].initiator == e->sender && same(p->hellos[i].nonce, b + 40, 32))
            return IPVX_CHECK_PROOF;
    if (p->hello_count == IPVX_PROOFS)
        return IPVX_CHECK_CAPACITY;
    if (!signature(e, e->sender, "hello", b, 160, b + 160))
        return IPVX_CHECK_SIGNATURE;
    return IPVX_CHECK_OK;
}

static enum ipvx_check reply(struct evidence *e, const struct ipvx_port_proofs *p)
{
    const uint8_t *b = e->body, *sid = e->view.session;
    int challenge = e->view.kind == IPVX_CHALLENGE;
    uint8_t a = challenge ? e->receiver : e->sender;
    uint8_t z = challenge ? e->sender : e->receiver;
    const struct ipvx_registration *nodes = e->policy->nodes;
    const struct ipvx_session_proof *prior;
    uint64_t expiry = number(b + 240, 8);
    size_t n;
    unsigned i;
    if (nft(b) != a || nft(b + 32) != z || !same(b + 144, nodes[a].mac, 6) ||
        !same(b + 150, nodes[z].mac, 6))
        return IPVX_CHECK_LINK;
    if (number(b + 64, 8) != 1 || number(b + 72, 8) != 1 ||
        b[236] != nodes[a].roles || b[237] != nodes[z].roles)
        return IPVX_CHECK_POLICY;
    if (expiry != EPOCH + 200 || expiry <= e->now || expiry - e->now > 300)
        return IPVX_CHECK_TIME;
    if (empty(b + 80, 32) || empty(b + 112, 32) || empty(sid, 32))
        return IPVX_CHECK_PROOF;
    n = domain(e->msg, "session");
    n += put(e->msg + n, e->registry->profile, 32);
    n += put(e->msg + n, b, 248);
    if (!hashed(e->msg, n, sid))
        return IPVX_CHECK_HASH;
    if (!signature(e, e->sender, challenge ? "challenge" : "confirm", b, 280, b + 280))
        return IPVX_CHECK_SIGNATURE;
    for (i = 0; i < p->hello_count; ++i)
        if (p->hellos[i].initiator == a && same(p->hellos[i].nonce, b + 80, 32))
            break;
    if (i == p->hello_count)
        return IPVX_CHECK_PROOF;
    if (p->hellos[i].us > e->us || (challenge && e->us - p->hellos[i].us > WINDOW_US))
        return IPVX_CHECK_TIME;
    prior = find_session(p, sid);
    if (challenge) {
        if (prior)
            return IPVX_CHECK_PROOF;
        for (i = 0; i < p->session_count; ++i) {
            const uint8_t *old = p->sessions[i].transcript;
            if (nft(old + 32) == z && same(old + 112, b + 112, 32))
                return IPVX_CHECK_PROOF;
        }
        if (p->session_count == IPVX_PROOFS)
            return IPVX_CHECK_CAPACITY;
    } else {
        if (!prior || !same(prior->transcript, b, 248))
            return IPVX_CHECK_PROOF;
        if (prior->us > e->us || e->us - prior->us > WINDOW_US)
            return IPVX_CHECK_TIME;
    }
    return IPVX_CHECK_OK;
}

static enum ipvx_check route(struct evidence *e, const uint8_t *rules)
{
    const struct ipvx_view *v = &e->view;
    const uint8_t *b = e->body;
    unsigned i, count = v->node_count;
    const uint8_t *sigs = rules + 40 * (count - 1);
    const uint8_t *last = sigs + 64 * count;
    if (nft(v->nodes[0]) != e->sender || empty(b + 120, 32))
        return IPVX_CHECK_PROOF;
    for (i = 0; i < count; ++i)
        if (nft(v->nodes[i]) == e->receiver || number(v->nodes[i] + 32, 8) != 1)
            return IPVX_CHECK_POLICY;
    if (!signature(e, e->sender, "route-link", b, (size_t)(last - b), last))
        return IPVX_CHECK_SIGNATURE;
    for (i = 0; i < count; ++i) {
        unsigned suffix = count - i;
        size_t n = domain(e->msg, "route-node");
        n += put(e->msg + n, e->registry->profile, 32);
        n += put(e->msg + n, b + 40, 128);
        e->msg[n++] = (uint8_t)suffix;
        n += put(e->msg + n, v->nodes[i], 40 * suffix);
        n += put(e->msg + n, rules + 40 * i, 40 * (suffix - 1));
        if (ipvx_verify(e->registry->keys[nft(v->nodes[i])], sigs + 64 * i, e->msg, n) != 1)
            return IPVX_CHECK_SIGNATURE;
    }
    return IPVX_CHECK_OK;
}

static enum ipvx_check packet(struct evidence *e)
{
    const struct ipvx_view *v = &e->view;
    const uint8_t *b = e->body, *hop = v->session;
    uint8_t src = nft(b + 100), dst = nft(b + 152);
    if (nft(hop + 80) != e->sender || nft(hop + 112) != e->receiver ||
        v->hop + 2 >= v->node_count)
        return IPVX_CHECK_LINK;
    if ((src != 1 && src != 2) || dst != 3 - src ||
        !same(b + 80, e->policy->nodes[src].owner, 20) ||
        !same(b + 132, e->policy->nodes[dst].owner, 20) ||
        !same(b + 184, e->policy->connections[src - 1], 32) ||
        number(b + 216, 8) != 1 || number(b + 224, 8) != 1 ||
        number(b + 232, 8) != 1 || v->ciphertext_size > 1500)
        return IPVX_CHECK_POLICY;
    if (!signature(e, e->sender, "hop", hop, 144, hop + 144))
        return IPVX_CHECK_SIGNATURE;
    if (!hashed(b, (size_t)(hop - b), hop + 48))
        return IPVX_CHECK_HASH;
    if (!signature(e, src, "packet", b, (size_t)(hop - 64 - b), hop - 64))
        return IPVX_CHECK_SIGNATURE;
    if (!hashed(v->ciphertext, v->ciphertext_size, v->ciphertext - 32))
        return IPVX_CHECK_HASH;
    return IPVX_CHECK_OK;
}

static enum ipvx_check traffic(struct evidence *e, const struct ipvx_port_proofs *p)
{
    const struct ipvx_view *v = &e->view;
    const struct ipvx_session_proof *proof = find_session(p, v->session);
    int adv = v->kind == IPVX_ROUTE, direct = adv && v->node_count == 1;
    const uint8_t *rules = e->body + (adv ? 172 + 40 * v->node_count : 360 + 32 * v->node_count);
    const uint8_t *times = e->body + (adv ? 152 : 336);
    uint64_t issued = number(times, 8), expires = number(times + 8, 8);
    uint64_t ttl = adv ? (direct ? 2 : 30) : 60;
    uint8_t a, b, prev = 0;
    unsigned i;
    if (!proof)
        return IPVX_CHECK_PROOF;
    a = nft(proof->transcript);
    b = nft(proof->transcript + 32);
    if (!((a == e->sender && b == e->receiver) || (a == e->receiver && b == e->sender)))
        return IPVX_CHECK_LINK;
    if (proof->us > e->us || e->now > number(proof->transcript + 240, 8) ||
        expires <= issued || expires - issued != ttl || issued > e->now + 5 ||
        e->now > expires || (direct && (issued > e->now || issued < e->now - 1)))
        return IPVX_CHECK_TIME;
    for (i = 0; i < v->node_count; ++i) {
        uint8_t node = nft(v->nodes[i]);
        int endpoint = (!adv && !i) || (!direct && i + 1 == v->node_count);
        if (!node || (node <= 2) != endpoint ||
            e->policy->nodes[node].roles != (endpoint ? 1 : 2))
            return IPVX_CHECK_POLICY;
        if (i && !edge(e->policy, prev, node, rules + 40 * (i - 1)))
            return IPVX_CHECK_POLICY;
        prev = node;
    }
    return adv ? route(e, rules) : packet(e);
}

static enum ipvx_check check_frame(struct evidence *e, const struct ipvx_port_proofs *p,
                                   const uint8_t *raw, size_t length)
{
    static const uint8_t broadcast[] = {255, 255, 255, 255, 255, 255};
    const struct ipvx_registration *nodes = e->policy->nodes;
    const struct ipvx_view *v = &e->view;
    if (ipvx_parse(raw, length, e->registry->profile, &e->view) != IPVX_PARSED ||
        v->kind == IPVX_ERROR)
        return IPVX_CHECK_FORMAT;
    if (!same(raw + 6, nodes[e->sender].mac, 6) ||
        !same(raw, v->kind == IPVX_HELLO ? broadcast : nodes[e->receiver].mac, 6))
        return IPVX_CHECK_LINK;
    if (!same(v->checkpoint, e->registry->checkpoint, 80) ||
        nodes[e->sender].roles != 2 || nodes[e->receiver].roles != 2 ||
        !edge(e->policy, e->sender, e->receiver, NULL) ||
        !edge(e->policy, e->receiver, e->sender, NULL))
        return IPVX_CHECK_POLICY;
    e->header = raw + 14;
    e->body = raw + 58;
    if (v->kind == IPVX_HELLO)
        return hello(e, p);
    if (v->kind <= IPVX_CONFIRM)
        return reply(e, p);
    return traffic(e, p);
}

enum ipvx_check ipvx_checked_record(struct ipvx_observer *obs,
    const struct ipvx_registry *registry, const struct ipvx_policy *policy,
    const uint8_t *record, size_t length, uint8_t answer[201])
{
    struct evidence e;
    uint8_t op, arg;
    if (!obs || !registry || !policy || !record || !answer || length < 8 ||
        length > 8 + 1514 || number(record + 6, 2) != length - 8 ||
        (obs->node != 7 && obs->node != 13))
        return IPVX_CHECK_FORMAT;
    e.us = (uint32_t)number(record, 4);
    if (e.us < obs->last_us || e.us / UINT32_C(1000000) > 1800)
        return IPVX_CHECK_TIME;
    op = record[4];
    arg = record[5];
    if ((op == IPVX_LINK_BOOT) != !obs->booted || op > IPVX_LINK_TX)
        return IPVX_CHECK_FORMAT;
    if (obs->booted && !same(obs->device.profile, registry->profile, 32))
        return IPVX_CHECK_POLICY;
    if (op <= IPVX_LINK_RECOVER) {
        if (length != 8 || arg != (obs->node == 7 ? 2 : 0))
            return IPVX_CHECK_FORMAT;
        put(obs->device.profile, registry->profile, 32);
        obs->booted = 1;
    } else {
        uint8_t peer;
        struct ipvx_port_proofs *p;
        enum ipvx_check result;
        if (arg > 1)
            return IPVX_CHECK_LINK;
        p = &obs->ports[arg];
        if (p->hello_count > IPVX_PROOFS || p->session_count > IPVX_PROOFS)
            return IPVX_CHECK_CAPACITY;
        peer = obs->node == 7 ? (arg ? 13 : 4) : (arg ? 19 : 7);
        e.sender = op == IPVX_LINK_TX ? obs->node : peer;
        e.receiver = op == IPVX_LINK_TX ? peer : obs->node;
        e.registry = registry;
        e.policy = policy;
        e.now = EPOCH + e.us / UINT32_C(1000000);
        result = check_frame(&e, p, record + 8, length - 8);
        if (result != IPVX_CHECK_OK)
            return result;

        /* Commit only after all fallible checks, including capacity. */
        if (e.view.kind == IPVX_HELLO) {
            struct ipvx_hello_proof *h = &p->hellos[p->hello_count++];
            h->us = e.us;
            h->initiator = e.sender;
            put(h->nonce, e.body + 40, 32);
        } else if (e.view.kind == IPVX_CHALLENGE) {
            struct ipvx_session_proof *s = &p->sessions[p->session_count++];
            s->us = e.us;
            put(s->sid, e.view.session, 32);
            put(s->transcript, e.body, 248);
        }
    }
    obs->last_us = e.us;
    ipvx_links_record(&obs->device, record + 4, answer);
    return IPVX_CHECK_OK;
}
