/* IPvX ROUTE-009, offline endpoint exercise 1. */
#include <stdio.h>
#include <stdlib.h>

enum { ID_SIZE = 32, BODY_SIZE = 208 };
enum state { EMPTY, WAITING, ACTIVE };

struct request {
    unsigned long deadline;
    unsigned char bytes[ID_SIZE + BODY_SIZE];
};

struct endpoint {
    enum state state;
    struct request pending;
};

static struct request block(unsigned origin, unsigned k, unsigned long deadline)
{
    struct request r;
    r.deadline = deadline;
    for (unsigned i = 0; i < ID_SIZE; ++i)
        r.bytes[i] = (unsigned char)((i + 32 * origin + k) % 256);
    for (unsigned i = 0; i < BODY_SIZE; ++i)
        r.bytes[ID_SIZE + i] = (unsigned char)((i + 17 * origin + 11 * k) % 251);
    return r;
}

static const char *offer(struct endpoint *ep, struct request candidate)
{
    if (ep->state != EMPTY)
        return "BUSY";
    ep->pending = candidate;
    ep->state = WAITING;
    return "WAIT";
}

static const char *discard(struct endpoint *ep, const char *reason)
{
    *ep = (struct endpoint){0};
    return reason;
}

/* Return the output token. For SEND-, transfer the original bytes to the caller. */
static const char *notify(struct endpoint *ep, unsigned long now, char op,
                          struct request *started)
{
    if (ep->state != WAITING)
        return "EMPTY";
    if (op == 'C')
        return discard(ep, "CANCEL");
    if (op == 'U')
        return discard(ep, "CLOCK");
    if (now >= ep->pending.deadline)
        return discard(ep, "EXPIRED");
    if (op == 'D' || op == 'H')
        return discard(ep, "POLICY");
    if (op == 'N')
        return "WAIT";
    if (op != 'R')
        return NULL;

    *started = ep->pending;
    *ep = (struct endpoint){.state = ACTIVE};
    return "SEND-";
}

int main(void)
{
    unsigned origin;
    unsigned long deadline;
    int count;
    while ((count = scanf("%u %lu", &origin, &deadline)) == 2) {
        struct endpoint ep = {0};
        struct request started = {0};
        char sep;
        do {
            unsigned long now;
            char op;
            if (scanf("%lu %c%c", &now, &op, &sep) != 3 ||
                (sep != ' ' && sep != '\n'))
                return EXIT_FAILURE;

            const char *token;
            enum state previous = ep.state;
            if (op == 'O' || op == 'B')
                token = offer(&ep, block(origin, op == 'O' ? 11 : 12, deadline));
            else
                token = notify(&ep, now, op, &started);

            if (!token || fputs(token, stdout) == EOF)
                return EXIT_FAILURE;
            if (previous == WAITING && ep.state == ACTIVE) {
                for (size_t i = 0; i < sizeof started.bytes; ++i)
                    if (printf("%02x", (unsigned)started.bytes[i]) < 0)
                        return EXIT_FAILURE;
            }
            if (putchar(sep) == EOF)
                return EXIT_FAILURE;
        } while (sep == ' ');
    }
    if (count != EOF || ferror(stdin) || fflush(stdout) == EOF)
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
