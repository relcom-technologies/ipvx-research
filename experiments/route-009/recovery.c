#include <assert.h>
#include <stdbool.h>
#include <stdio.h>

enum id { X, Y, IDS };
enum phase { REFUSED = -1, EMPTY, UNKNOWN, A, C };
enum stop { BEFORE, SAVED, SHOWN, ACKED, CONTROL };

struct event { enum id id; enum phase phase; int time; };
struct row { int number, count; struct event events[3]; };
static const struct row schedule[] = {
    { 3, 1, {{X,A,1999999}}},
    { 3, 2, {{X,A,1999999}, {Y,C,2500000}}},
    { 3, 3, {{X,A,1999999}, {Y,C,2500000}, {X,C,2750000}}},
    {15, 1, {{X,C,2000000}}},
    {31, 1, {{X,C,2250000}}},
    {31, 3, {{X,C,2250000}, {Y,C,2500000}, {X,C,2750000}}},
    {59, 2, {{X,C,2000001}, {X,A,2400000}}},
    {60, 3, {{X,C,2000001}, {X,REFUSED,2400000}, {Y,REFUSED,2500000}}}
};

struct command {
    enum phase phase;
    int deadline, first, completion;
    bool pending;
};
struct store { int sender; struct command commands[IDS]; };
struct notice { int sender; enum id id; enum phase phase; };
struct consumer { int seen; struct notice last; };

static void start(struct command *cmd, int time)
{
    if (cmd->phase == EMPTY)
        *cmd = (struct command){UNKNOWN, time + 2000000, -1, -1, false};
}

static struct notice present(const struct store *db, enum id id, struct consumer *app)
{
    assert(db->commands[id].pending);
    app->seen++;
    app->last = (struct notice){db->sender, id, db->commands[id].phase};
    return app->last;
}

static void acknowledge(struct store *db, struct notice n)
{
    struct command *cmd = &db->commands[n.id];
    assert(db->sender == n.sender && cmd->pending && cmd->phase == n.phase);
    cmd->pending = false;
}

static void process(struct store *db, struct event e, enum stop stop, struct consumer *app)
{
    struct command txn = db->commands[e.id];
    assert(txn.phase != EMPTY && !txn.pending);
    if (e.phase == REFUSED || e.phase <= txn.phase)
        return;

    if (txn.phase == UNKNOWN)
        txn.first = e.time;
    if (e.phase == C)
        txn.completion = e.time;
    txn.phase = e.phase;
    txn.pending = true;
    if (stop == BEFORE)
        return;
    db->commands[e.id] = txn;
    if (stop == SAVED)
        return;
    struct notice n = present(db, e.id, app);
    if (stop != SHOWN)
        acknowledge(db, n);
}

static const char *timing(bool known, int time, int deadline)
{
    if (!known)
        return "-";
    if (time < 0)
        return "?";
    return time <= deadline ? "ok" : "late";
}

static void run(int sender, const struct row *row, enum stop stop)
{
    static const char *const stops[] = {"before", "saved", "shown", "acked", "control"};
    static const char *const states[] = {"EMPTY", "UNKNOWN", "ACCEPTED", "COMPLETED"};
    struct store disk = {.sender = sender};
    struct consumer app = {0};
    start(&disk.commands[X], 0);
    start(&disk.commands[X], 1000000); /* Retry the existing command. */
    for (int i = 0; i < row->count; i++) {
        struct event e = row->events[i];
        if (e.time >= 2100000)
            start(&disk.commands[Y], 2100000);
        process(&disk, e, i + 1 == row->count ? stop : ACKED, &app);
    }

    /* A reopen reads only the committed record. The app survives the stop. */
    const struct store first = disk;
    const int seen = app.seen;
    char pending[3] = "-";
    for (enum id id = X; id < IDS; id++) {
        if (!first.commands[id].pending)
            continue;
        assert(app.seen == seen);
        struct notice previous = app.last;
        struct notice n = present(&first, id, &app);
        if (stop == SHOWN)
            assert(previous.sender == n.sender && previous.id == n.id && previous.phase == n.phase);
        pending[0] = "XY"[n.id];
        pending[1] = n.phase == A ? 'A' : 'C';
        acknowledge(&disk, n);
    }

    const struct store second = disk;
    printf("%d %d %s", row->number + 80 * (sender - 1), row->events[row->count - 1].time, stops[stop]);
    for (enum id id = X; id < IDS; id++) {
        const struct command a = first.commands[id], b = second.commands[id];
        assert(!b.pending && a.phase == b.phase && a.deadline == b.deadline);
        assert(a.first == b.first && a.completion == b.completion);
        printf(" %s %s %s", states[a.phase], timing(a.phase >= A, a.first, a.deadline),
               timing(a.phase == C, a.completion, a.deadline));
    }
    printf(" %d %s\n", seen, pending);
}

int main(void)
{
    for (int sender = 1; sender <= 2; sender++) {
        for (size_t i = 0; i < sizeof schedule / sizeof schedule[0]; i++) {
            if (i < 5) {
                for (enum stop stop = BEFORE; stop <= ACKED; stop++)
                    run(sender, &schedule[i], stop);
            } else {
                run(sender, &schedule[i], CONTROL);
            }
        }
    }
    return fflush(stdout) == EOF || ferror(stdout);
}
