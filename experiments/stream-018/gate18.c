/* STREAM-018 local gate. One process owns one opening and one pending token. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { OPEN = 1, EXTEND, HOLD, RELEASE, OBSERVE };
enum { OK, FORMAT, BINDING, TIME, UNAVAILABLE, REVOKED, EXPIRED, GRANT,
       CLOSED, QUEUE };
enum { REQUEST = 112, REPLY = 56, KEY = 32 };

struct gate {
    int opened, closed;
    uint64_t origin, last, packet, latest, expiry;
    int64_t initial_offset, last_offset, peak;
    uint8_t scope[KEY], pending[KEY];
};

static uint64_t read64(const uint8_t *p)
{
    uint64_t value = 0;
    int i;
    for (i = 0; i < 8; ++i)
        value = (value << 8) | p[i];
    return value;
}

static void write64(uint8_t *p, uint64_t value)
{
    int i;
    for (i = 7; i >= 0; --i) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

static int empty(const uint8_t *key)
{
    static const uint8_t zero[KEY] = {0};
    return memcmp(key, zero, KEY) == 0;
}

static int jumped(int64_t delta)
{
    return delta < -INT64_C(5000000000) || delta > INT64_C(5000000000);
}

/* The reply body starts clear and is filled only after the last check. */
static uint8_t decide(struct gate *g, const uint8_t *in, uint8_t *out)
{
    const uint8_t op = in[4], status = in[5];
    const uint64_t m = read64(in + 8), w = read64(in + 16);
    const uint64_t c = read64(in + 24), l = read64(in + 32);
    const uint64_t u = read64(in + 40);
    const uint8_t *scope = in + 48, *token = in + 80;
    const int grant = op == OPEN || op == EXTEND;
    const int item = op == HOLD || op == RELEASE;
    int64_t offset, peak, budget;
    uint64_t origin, elapsed, ceiling, expiry;

    if (g->closed)
        return CLOSED;
    if (memcmp(in, "IXG1", 4) || op < OPEN || op > OBSERVE || status > 3 ||
        in[6] || in[7] || m > UINT64_C(4000000000000000000) ||
        w > UINT64_C(4000000000000000000) || c > l ||
        l > UINT64_C(4000000000) || empty(scope) || (!grant && u) ||
        (item ? empty(token) : !empty(token)))
        return FORMAT;
    if (!g->opened && op != OPEN)
        return BINDING;
    if (g->opened && (op == OPEN || c != g->packet || l != g->latest ||
                      memcmp(scope, g->scope, KEY)))
        return BINDING;

    /* Each checked clock is at most 4e18 ns. An offset difference fits
       in [-8e18, 8e18] even for opposite signs. */
    offset = (int64_t)w - (int64_t)m;
    if (status == 3 || l > w / UINT64_C(1000000000) + 5 ||
        (g->opened && (m < g->last || jumped(offset - g->initial_offset) ||
                       jumped(offset - g->last_offset))))
        return TIME;
    if (status == 1)
        return UNAVAILABLE;
    if (status == 2)
        return REVOKED;

    origin = g->opened ? g->origin : m;
    elapsed = m - origin;
    peak = g->opened && g->peak > offset ? g->peak : offset;
    budget = ((int64_t)c + 1801) * INT64_C(1000000000) - peak - (int64_t)origin;
    if (budget <= 0)
        return EXPIRED;
    ceiling = (uint64_t)budget / 1000;
    if (ceiling > 190000000)
        ceiling = 190000000;
    if (elapsed >= ceiling * 1000 ||
        (g->opened && elapsed >= g->expiry * 1000))
        return EXPIRED;

    expiry = g->expiry < ceiling ? g->expiry : ceiling;
    if (grant) {
        if (u <= g->expiry || u > ceiling || u > elapsed / 1000 + 4500000)
            return GRANT;
        expiry = u;
    }
    if ((op == HOLD && !empty(g->pending)) ||
        (op == RELEASE && memcmp(token, g->pending, KEY)))
        return QUEUE;

    if (op == OPEN) {
        g->opened = 1;
        g->origin = origin;
        g->initial_offset = offset;
        g->packet = c;
        g->latest = l;
        memcpy(g->scope, scope, KEY);
    } else if (op == HOLD) {
        memcpy(g->pending, token, KEY);
    } else if (op == RELEASE) {
        memcpy(out + 24, g->pending, KEY);
        memset(g->pending, 0, KEY);
    }
    g->last = m;
    g->last_offset = offset;
    g->peak = peak;
    g->expiry = expiry;
    write64(out + 8, ceiling);
    write64(out + 16, expiry);
    return OK;
}

int main(void)
{
    struct gate g = {0};
    uint8_t in[REQUEST];
    for (;;) {
        uint8_t out[REPLY] = {'I', 'X', 'A', '1'};
        size_t n = fread(in, 1, sizeof in, stdin);
        if (n != sizeof in)
            return n == 0 && feof(stdin) && !ferror(stdin) ? 0 : 1;
        out[4] = in[4];
        out[5] = decide(&g, in, out);
        if (out[5] != OK) {
            memset(&g, 0, sizeof g);
            g.closed = 1;
        }
        if (fwrite(out, 1, sizeof out, stdout) != sizeof out || fflush(stdout))
            return 1;
    }
}
