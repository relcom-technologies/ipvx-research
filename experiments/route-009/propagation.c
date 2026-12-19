/* IPvX ROUTE-009. One independent, scheduled request per input row. */
#include <stdio.h>
#include <string.h>

enum { PARTICIPANTS = 14 };
struct decision {
    const char *result;
    int tick, node, data, receipts, delivered, confirmed;
};

/* The withdrawn direction is identified by its source, or 0 for neither. */
static struct decision decide(int origin, int withdrawn,
                              const long installed[PARTICIPANTS])
{
    /* Node ID and zero-based time column on the path from 1 to 2. */
    static const struct { int node, column; } path[] = {
        {1, 0}, {3, 2}, {4, 3}, {8, 4}, {14, 5}, {19, 6}, {22, 7}, {2, 1}
    };
    struct decision d = {"confirmed", 16, 0, 0, 0, 0, 0};

    for (int tick = 0; tick < 16; ++tick) {
        int hop = tick < 8 ? tick : 15 - tick;
        int pos = origin == 1 ? hop : 7 - hop;
        int source = tick < 8 ? origin : 3 - origin;
        long now = 6750000L + 10000L * tick;

        /* Updates win ties. Only tick zero requires both directions. */
        if (withdrawn && (tick == 0 || withdrawn == source) &&
            installed[path[pos].column] <= now) {
            d.tick = tick;
            d.node = path[pos].node;
            d.result = tick == 0 ? "unsent" : tick < 8 ? "data-stop" :
                       tick == 8 ? "no-return" : "receipt-stop";
            return d;
        }

        /* Charge each send before the next node decides on reception. */
        if (tick < 7)
            ++d.data;
        else if (tick == 7)
            d.delivered = 1;
        else if (tick < 15)
            ++d.receipts;
        else
            d.confirmed = 1;
    }
    return d;
}

int main(void)
{
    long id, installed[PARTICIPANTS];
    int origin, fields;
    char change[8];

    while ((fields = scanf("%ld %d %7s", &id, &origin, change)) == 3) {
        for (int i = 0; i < PARTICIPANTS; ++i)
            if (scanf("%ld", &installed[i]) != 1)
                return 1;

        int withdrawn = strcmp(change, "forward") == 0 ? 1 :
                        strcmp(change, "reverse") == 0 ? 2 : 0;
        struct decision d = decide(origin, withdrawn, installed);
        if (printf("%ld %s %d %d %d %d %d %d\n", id, d.result, d.tick, d.node,
                   d.data, d.receipts, d.delivered, d.confirmed) < 0)
            return 1;
    }
    return fields != EOF || ferror(stdin) || fflush(stdout) == EOF;
}
