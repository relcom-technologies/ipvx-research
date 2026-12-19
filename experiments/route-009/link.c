#include "link.h"

typedef char ipvx_links_size_check[sizeof(struct ipvx_links) <= 512 ? 1 : -1];

/* The parser lends spans into a reusable frame buffer. Keep owned copies
 * of every identifier that survives the current local event. */
static void store32(uint8_t dst[32], const uint8_t *src)
{
    unsigned i;
    for (i = 0; i < 32; ++i)
        dst[i] = src ? src[i] : 0;
}

static int equal32(const uint8_t *a, const uint8_t *b)
{
    unsigned i;
    for (i = 0; i < 32; ++i)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static void owe(struct ipvx_links *s, uint8_t kind, uint8_t port,
                const uint8_t *binding)
{
    s->owed_kind = kind;
    s->owed_port = port;
    store32(s->owed_binding, binding);
}

static void reset(struct ipvx_links *s, uint8_t recovering, uint8_t preferred)
{
    unsigned i;
    for (i = 0; i < 2; ++i) {
        struct ipvx_link *p = &s->ports[i];
        ipvx_attempt_clear(&p->pending);
        store32(p->session, NULL);
        p->flags = 0;
        p->sent = p->received = 0;
    }
    s->preferred = preferred;
    s->recovering = recovering;
    owe(s, 0, 0, NULL);
}

uint8_t ipvx_links_ready(const struct ipvx_links *s)
{
    unsigned i;
    for (i = 0; i < 2; ++i)
        if ((s->ports[i].flags & (IPVX_LINK_INSTALLED | IPVX_LINK_PROVISIONAL))
            != IPVX_LINK_INSTALLED)
            return 0;
    return 1;
}

uint8_t ipvx_links_probes(const struct ipvx_links *s)
{
    unsigned i;
    uint8_t mask = 0;
    for (i = 0; i < 2; ++i) {
        uint8_t flags = s->ports[i].flags;
        int empty = !(flags & IPVX_LINK_INSTALLED);
        if (s->recovering) {
            if ((flags & IPVX_LINK_PROVISIONAL) ||
                (empty && !(flags & IPVX_LINK_ANSWERED)))
                mask |= 1u << i;
        } else if (empty && (s->preferred & (1u << i))) {
            mask |= 1u << i;
        }
    }
    return mask;
}

/* Call only after completing the pending attempt. The answered flag
 * belongs to the whole generation, while counters belong to a session. */
static void install(struct ipvx_link *p, const uint8_t *session, int provisional)
{
    store32(p->session, session);
    p->flags = (p->flags & IPVX_LINK_ANSWERED) | IPVX_LINK_INSTALLED;
    if (provisional)
        p->flags |= IPVX_LINK_PROVISIONAL;
    p->sent = p->received = 0;
}

static uint8_t handshake(struct ipvx_links *s, uint8_t port, int tx,
                         const struct ipvx_view *v)
{
    struct ipvx_link *p = &s->ports[port];
    const uint8_t *nonce = ipvx_initiator_nonce(v);
    int preferred = (s->preferred & (1u << port)) != 0;

    if (v->kind == IPVX_HELLO) {
        if (tx) {
            if (!(ipvx_links_probes(s) & (1u << port)))
                return IPVX_LINK_REFUSED;
            return ipvx_attempt_start(&p->pending, IPVX_CHALLENGE, nonce);
        }
        if (s->recovering && preferred && !(p->flags & IPVX_LINK_INSTALLED))
            return IPVX_LINK_PREFER;
        owe(s, IPVX_CHALLENGE, port, nonce);
    } else if (v->kind == IPVX_CHALLENGE) {
        if (tx) {
            if (s->owed_kind != IPVX_CHALLENGE || !equal32(s->owed_binding, nonce))
                return IPVX_LINK_REFUSED;
            if (!ipvx_attempt_start(&p->pending, IPVX_CONFIRM, v->session))
                return IPVX_LINK_REFUSED;
            if (s->recovering && !preferred)
                p->flags |= IPVX_LINK_ANSWERED;
            owe(s, 0, 0, NULL);
        } else {
            if (!ipvx_attempt_matches(&p->pending, IPVX_CHALLENGE, nonce))
                return IPVX_LINK_SUPERSEDED;
            owe(s, IPVX_CONFIRM, port, v->session);
        }
    } else if (tx) {
        if (s->owed_kind != IPVX_CONFIRM || !equal32(s->owed_binding, v->session) ||
            !ipvx_attempt_complete(&p->pending, IPVX_CHALLENGE, nonce))
            return IPVX_LINK_REFUSED;
        install(p, v->session, s->recovering);
        owe(s, 0, 0, NULL);
    } else {
        int replacing = (p->flags & IPVX_LINK_INSTALLED) != 0;
        if (!ipvx_attempt_complete(&p->pending, IPVX_CONFIRM, v->session))
            return IPVX_LINK_SUPERSEDED;
        install(p, v->session, 0);
        if (s->recovering || replacing)
            owe(s, IPVX_ROUTE, port, v->session);
    }
    return IPVX_LINK_OK;
}

static uint8_t sequenced(struct ipvx_links *s, uint8_t port, int tx,
                         const struct ipvx_view *v)
{
    struct ipvx_link *p = &s->ports[port];
    int direct = v->kind == IPVX_ROUTE && v->node_count == 1;

    /* A short return is the only sequenced send allowed while an output
     * is owed. Its lifetime and origin have already been checked upstream. */
    if (tx && (direct || s->owed_kind)) {
        if (!direct || s->owed_kind != IPVX_ROUTE || !equal32(s->owed_binding, v->session))
            return IPVX_LINK_REFUSED;
    }
    if (!(p->flags & IPVX_LINK_INSTALLED) || !equal32(p->session, v->session))
        return IPVX_LINK_WRONG_SESSION;
    if (tx ? (p->sent == UINT64_MAX || v->sequence != p->sent + 1)
           : v->sequence <= p->received)
        return IPVX_LINK_WRONG_SEQUENCE;
    if (direct && (v->sequence != 1 || (!tx && !(p->flags & IPVX_LINK_PROVISIONAL))))
        return IPVX_LINK_REFUSED;

    if (!tx && v->kind == IPVX_ROUTE) {
        p->received = v->sequence;
        p->flags &= (uint8_t)~IPVX_LINK_PROVISIONAL;
        if (direct)
            return IPVX_LINK_RETURN;
        return ipvx_links_ready(s) ? IPVX_LINK_OK : IPVX_LINK_HOLD;
    }
    if (!direct && !ipvx_links_ready(s))
        return IPVX_LINK_REFUSED;
    if (tx) {
        p->sent = v->sequence;
        if (direct)
            owe(s, 0, 0, NULL);
    } else {
        p->received = v->sequence;
    }
    return IPVX_LINK_OK;
}

uint8_t ipvx_links_step(struct ipvx_links *s, uint8_t op, uint8_t arg,
                        const uint8_t *frame, size_t length)
{
    struct ipvx_view v;
    int tx = op == IPVX_LINK_TX;
    if (!s)
        return IPVX_LINK_REFUSED;
    if (op == IPVX_LINK_BOOT || op == IPVX_LINK_RECOVER) {
        if (length || arg > 3)
            return IPVX_LINK_REFUSED;
        reset(s, op == IPVX_LINK_RECOVER, arg);
        return IPVX_LINK_OK;
    }
    if ((!tx && op != IPVX_LINK_RX) || arg > 1)
        return IPVX_LINK_REFUSED;
    if (s->owed_kind && (!tx || arg != s->owed_port))
        return IPVX_LINK_REFUSED;
    if (ipvx_parse(frame, length, s->profile, &v) != IPVX_PARSED ||
        v.kind == IPVX_ERROR || (s->owed_kind && s->owed_kind != v.kind))
        return IPVX_LINK_REFUSED;
    if (v.kind <= IPVX_CONFIRM)
        return handshake(s, arg, tx, &v);
    return sequenced(s, arg, tx, &v);
}

static void put64(uint8_t *out, uint64_t value)
{
    unsigned i;
    for (i = 8; i > 0; --i) {
        out[i - 1] = (uint8_t)value;
        value >>= 8;
    }
}

void ipvx_links_record(struct ipvx_links *s, const uint8_t *record, uint8_t out[201])
{
    size_t length = ((size_t)record[2] << 8) | record[3];
    unsigned i;
    out[0] = ipvx_links_step(s, record[0], record[1], record + 4, length);
    out[1] = ipvx_links_ready(s);
    out[2] = ipvx_links_probes(s);
    out[3] = s->owed_kind;
    out[4] = s->owed_port;
    store32(out + 5, s->owed_binding);
    for (i = 0; i < 2; ++i) {
        const struct ipvx_link *p = &s->ports[i];
        uint8_t *row = out + 37 + 82 * i;
        row[0] = p->pending.expected;
        store32(row + 1, p->pending.binding);
        store32(row + 33, p->session);
        row[65] = p->flags;
        put64(row + 66, p->sent);
        put64(row + 74, p->received);
    }
}
