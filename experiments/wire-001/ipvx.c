#include "ipvx.h"

static int equal(const uint8_t *a, const uint8_t *b, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i)
        if (a[i] != b[i])
            return 0;
    return 1;
}

const uint8_t *ipvx_initiator_nonce(const struct ipvx_view *view)
{
    if (!view || !view->nodes[0])
        return NULL;
    if (view->kind == IPVX_HELLO)
        return view->nodes[0] + 40;
    if (view->kind == IPVX_CHALLENGE || view->kind == IPVX_CONFIRM)
        return view->nodes[0] + 80;
    return NULL;
}

static uint16_t word(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static uint64_t sequence(const uint8_t *bytes)
{
    uint64_t value = 0;
    unsigned i;
    for (i = 0; i < 8; ++i)
        value = (value << 8) | bytes[i];
    return value;
}

static int unique(const struct ipvx_view *v)
{
    unsigned i, j;
    for (i = 1; i < v->node_count; ++i)
        for (j = 0; j < i; ++j)
            if (equal(v->nodes[i], v->nodes[j], 32))
                return 0;
    return 1;
}

static enum ipvx_status route(const uint8_t *p, size_t size, struct ipvx_view *v)
{
    unsigned i;
    if (size < 216)
        return IPVX_MALFORMED_HEADER;
    v->node_count = p[212];
    if (p[213] || p[214] || p[215])
        return IPVX_NONCANONICAL;
    if (v->node_count < 1 || v->node_count > 8)
        return IPVX_ROUTE_INVALID;
    if (size != 240u + 144u * v->node_count)
        return IPVX_MALFORMED_HEADER;
    v->session = p + 44;
    v->sequence = sequence(p + 76);
    v->checkpoint = p + 84;
    for (i = 0; i < v->node_count; ++i)
        v->nodes[i] = p + 216 + 40*i;
    return unique(v) ? IPVX_PARSED : IPVX_ROUTE_INVALID;
}

static enum ipvx_status packet(const uint8_t *p, size_t size, struct ipvx_view *v)
{
    unsigned i;
    if (size < 400)
        return IPVX_MALFORMED_HEADER;
    if (p[399])
        return IPVX_NONCANONICAL;
    if (size < 404)
        return IPVX_MALFORMED_HEADER;
    if (p[402] || p[403])
        return IPVX_NONCANONICAL;
    v->node_count = p[398];
    if (v->node_count < 2 || v->node_count > 8)
        return IPVX_ROUTE_INVALID;
    v->ciphertext_size = word(p + 400);
    /* Widen first, including on targets with 16-bit unsigned int. */
    if (v->ciphertext_size < 16 || size != 700UL + 72UL*v->node_count + v->ciphertext_size)
        return IPVX_MALFORMED_HEADER;
    v->checkpoint = p + 44;
    v->session = p + size - 208;
    v->sequence = sequence(v->session + 32);
    v->hop = v->session[40];
    for (i = 41; i < 48; ++i)
        if (v->session[i])
            return IPVX_NONCANONICAL;
    for (i = 0; i < v->node_count; ++i)
        v->nodes[i] = p + 404 + 32*i;
    if (!unique(v) || !equal(v->nodes[0], p + 144, 32) ||
        !equal(v->nodes[v->node_count-1], p + 196, 32) ||
        v->hop >= v->node_count-1 ||
        !equal(v->nodes[v->hop], p + size - 128, 32) ||
        !equal(v->nodes[v->hop+1], p + size - 96, 32) ||
        p[396] < v->node_count-1 || p[396] > 7)
        return IPVX_ROUTE_INVALID;
    if (p[397] != v->kind-IPVX_DATA)
        return IPVX_NONCANONICAL;
    v->ciphertext = p + 428 + 72*v->node_count;
    return IPVX_PARSED;
}

enum ipvx_status ipvx_parse(const uint8_t *frame, size_t length,
                            const uint8_t profile[32], struct ipvx_view *out)
{
    static const uint8_t magic[] = {0x42, 0x43, 0x50, 0x30};
    struct ipvx_view v = {0};
    enum ipvx_status status = IPVX_PARSED;
    const uint8_t *p;
    size_t size;
    if (!out)
        return IPVX_MALFORMED_HEADER;
    *out = v;
    if (!frame || !profile || length < 14 + 44 || word(frame + 12) != 0x88b5u)
        return IPVX_MALFORMED_HEADER;
    p = frame + 14;
    size = length - 14;
    if (!equal(p, magic, 4))
        return IPVX_MALFORMED_HEADER;
    v.kind = p[6];
    if (p[4] != 0 || p[5] != 2 || v.kind < IPVX_HELLO || v.kind > IPVX_ERROR)
        return IPVX_UNSUPPORTED_VERSION;
    if (size > 1500 || word(p + 8) > 1500)
        return IPVX_PACKET_TOO_LARGE;
    if (size != word(p + 8))
        return IPVX_MALFORMED_HEADER;
    if (p[7] || p[10] || p[11])
        return IPVX_NONCANONICAL;
    if (!equal(p + 12, profile, 32))
        return IPVX_PROFILE_MISMATCH;
    switch (v.kind) {
    case IPVX_HELLO:
        if (size != 268)
            return IPVX_MALFORMED_HEADER;
        if (p[197])
            return IPVX_NONCANONICAL;
        v.checkpoint = p + 116;
        v.node_count = 1;
        v.nodes[0] = p + 44;
        break;
    case IPVX_CHALLENGE:
    case IPVX_CONFIRM:
        if (size != 388)
            return IPVX_MALFORMED_HEADER;
        if (p[282] || p[283])
            return IPVX_NONCANONICAL;
        v.checkpoint = p + 200;
        v.session = p + 292;
        v.node_count = 2;
        v.nodes[0] = p + 44;
        v.nodes[1] = p + 76;
        break;
    case IPVX_ROUTE:
        status = route(p, size, &v);
        break;
    default:
        status = packet(p, size, &v);
        break;
    }
    if (status == IPVX_PARSED)
        *out = v;
    return status;
}
