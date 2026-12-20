#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum state { EMPTY, WAIT, UNKNOWN, ACCEPTED, COMPLETED };
enum timing { UNSEEN, ON_TIME, LATE };

struct request {
    char id[65];
    unsigned long long start;
    enum state state;
    enum timing first, completion;
};

static enum timing when(const struct request *r, unsigned long long now)
{
    return now - r->start > 2000000ULL ? LATE : ON_TIME;
}

static void print_record(const struct request *r)
{
    static const char *const states[] = {
        "EMPTY", "WAIT", "UNKNOWN", "ACCEPTED", "COMPLETED"
    };
    static const char *const timings[] = { "-", "ok", "late" };
    printf(" %s %s %s", states[r->state], timings[r->first],
           timings[r->completion]);
}

int main(void)
{
    struct request records[2] = {0};
    struct request *active = NULL;
    unsigned count = 0;
    char previous[32] = "", number[32], time[32], op[10], id[65];
    int fields;

    while ((fields = scanf("%31s %31s %9s %64s", number, time, op, id)) == 4) {
        unsigned long long now = strtoull(time, NULL, 10);
        if (strcmp(number, previous) != 0) {
            strcpy(previous, number);
            memset(records, 0, sizeof records);
            active = NULL;
            count = 0;
        }

        /* Expire the slot before dispatch, including on receipt events. */
        if (active && when(active, now) == LATE) {
            active->state = UNKNOWN;
            active = NULL;
        }

        if (strcmp(op, "START") == 0) {
            if (active || count == 2)
                return EXIT_FAILURE;
            active = &records[count++];
            strcpy(active->id, id);
            active->start = now;
            active->state = WAIT;
        } else if (strcmp(op, "ACCEPTED") == 0 || strcmp(op, "COMPLETED") == 0) {
            /* A retained record can receive a reply while the other waits. */
            struct request *r = records;
            while (r != records + count && strcmp(r->id, id) != 0)
                ++r;
            if (r == records + count)
                return EXIT_FAILURE;
            if (active == r)
                active = NULL;
            if (r->first == UNSEEN) {
                r->first = when(r, now);
                r->state = ACCEPTED;
            }
            if (strcmp(op, "COMPLETED") == 0 && r->completion == UNSEEN) {
                r->completion = when(r, now);
                r->state = COMPLETED;
            }
        } else if (strcmp(op, "RETRY") != 0 && strcmp(op, "TICK") != 0) {
            return EXIT_FAILURE;
        }

        printf("%s %s %c", number, time,
               active == NULL ? '-' : active == records ? 'X' : 'Y');
        print_record(&records[0]);
        print_record(&records[1]);
        putchar('\n');
    }
    if (fields != EOF || ferror(stdin) || fflush(stdout) == EOF || ferror(stdout))
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
