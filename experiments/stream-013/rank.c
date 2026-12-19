/* STREAM-013 local ranking. The caller supplies a stable document through EOF. */
#include <stddef.h>
#include <stdint.h>

enum {
    LIMIT = 256,
    HOPS = 9, NODES = 10,
    NODE_BYTES = 32, EDGE_BYTES = 40, SESSION_BYTES = 32,
    FIXED = NODES + NODE_BYTES + SESSION_BYTES,
    PER_HOP = NODE_BYTES + EDGE_BYTES
};

static size_t record_size(unsigned h)
{
    return FIXED + PER_HOP * h;
}

static int compare(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i])
            return (int)a[i] - (int)b[i];
    }
    return 0;
}

static const uint8_t *node(const uint8_t *r, unsigned n)
{
    return r + NODES + NODE_BYTES * n;
}

static int valid_nodes(const uint8_t *r, const uint8_t *first)
{
    static const uint8_t zero[NODE_BYTES] = {0};

    if (compare(node(r, 0), node(first, 0), NODE_BYTES) ||
        compare(node(r, r[HOPS]), node(first, first[HOPS]), NODE_BYTES))
        return 0;

    for (unsigned i = 0; i <= r[HOPS]; ++i) {
        if (!compare(node(r, i), zero, NODE_BYTES))
            return 0;
        for (unsigned j = 0; j < i; ++j) {
            if (!compare(node(r, i), node(r, j), NODE_BYTES))
                return 0;
        }
    }
    return 1;
}

static int compatible(const uint8_t *a, const uint8_t *b)
{
    /* Equal non-direct routes already intersect at an interior node. */
    if (b[0] != 3 || (a[HOPS] == 1 && b[HOPS] == 1))
        return 0;
    for (unsigned i = 1; i < a[HOPS]; ++i) {
        for (unsigned j = 1; j < b[HOPS]; ++j) {
            if (!compare(node(a, i), node(b, j), NODE_BYTES))
                return 0;
        }
    }
    return 1;
}

/* Prefix hop counts fit in 11 bits. Byte offsets could exceed 16 bits. */
static const uint8_t *record(const uint8_t *first, const uint_least16_t *prefix,
                             unsigned index)
{
    return first + (size_t)index * FIXED + (size_t)prefix[index] * PER_HOP;
}

/* Return 0 for malformed input without writing output, else the byte count. */
int ipvx_pair(const uint8_t *input, size_t length, uint8_t output[5])
{
    uint_least16_t prefix[LIMIT];
    uint8_t order[LIMIT];
    unsigned total_hops = 0;

    if (!input || !output || length < 2)
        return 0;
    unsigned count = (unsigned)input[0] * 256u + input[1];
    if (count > LIMIT)
        return 0;

    const uint8_t *first = input + 2;
    const uint8_t *r = first;
    length -= 2;
    for (unsigned i = 0; i < count; ++i) {
        if (length < NODES || (r[0] != 1 && r[0] != 3))
            return 0;
        unsigned h = r[HOPS];
        if (h < 1 || h > 7 || length < record_size(h))
            return 0;

        /* h * (2^32 - 1) has high word h - 1 and low word 2^32 - h. */
        const uint8_t ceiling[8] = {
            0, 0, 0, (uint8_t)(h - 1), 255, 255, 255, (uint8_t)(256 - h)
        };
        if (compare(r + 1, ceiling, sizeof ceiling) > 0 || !valid_nodes(r, first))
            return 0;

        /* Scan the whole sorted prefix for duplicates, even across costs.
           Big-endian fields following the mask are already in rank order. */
        unsigned pos = i;
        for (unsigned j = 0; j < i; ++j) {
            const uint8_t *p = record(first, prefix, order[j]);
            int identity = (int)h - (int)p[HOPS];
            if (!identity)
                identity = compare(r + NODES, p + NODES, record_size(h) - NODES);
            if (!identity)
                return 0;
            int by_cost = compare(r + 1, p + 1, HOPS - 1);
            if (pos == i && (by_cost < 0 || (!by_cost && identity < 0)))
                pos = j;
        }
        for (unsigned j = i; j > pos; --j)
            order[j] = order[j - 1];
        order[pos] = (uint8_t)i;
        prefix[i] = (uint_least16_t)total_hops;
        total_hops += h;
        r += record_size(h);
        length -= record_size(h);
    }
    if (length)
        return 0;

    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *a = record(first, prefix, order[i]);
        for (unsigned j = 0; j < count; ++j) {
            const uint8_t *b = record(first, prefix, order[j]);
            if (compatible(a, b)) {
                /* The largest original index is 255. */
                output[0] = 1;
                output[1] = 0;
                output[2] = order[i];
                output[3] = 0;
                output[4] = order[j];
                return 5;
            }
        }
    }
    output[0] = 0;
    return 1;
}
