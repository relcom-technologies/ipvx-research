# ROUTE-009 · Stop the sender around its receipt commit

## Procedure fixed before measurement

Baseline `1f72673d580dff75b1de76a8efd1d01e1f421332`. The [two-request trial](settlement-method.md)
kept timing and application reports in memory. The BCP journal retains
the verified phase and result digest. Test whether a private local
addition can retain first-reply and completion timing and report
committed advances to the application after a process stops.

Use the [standalone predictions task](recovery-exercise.md) and its
exact order. Freeze an answer from a separate context with only those
instructions before comparison. This remains a single operator.
Use the original signed settlement exchange through each cut with
the same pinned local EVM input, paired paths and ordinary Core checks.
Each trial starts with fresh keys or session randomness as in that
exchange, an empty private sender journal and two distinct IDs with
the same body. Use the existing synthetic clock. Do not change the
shared BCP journal, wire, permissions, routing or retransmission.

Stop just the local trial process with an immediate exit at each cut,
without orderly SQLite shutdown. Before commit stop after inserting
the observation in the same transaction. Use a flushed line to the
parent as a visible notification. Store acknowledgements separately
from the receipt transaction. Check stop-specific exit codes. Reopen
from another process with no sender state, transport or clock, compare
the scoped requests, phases and result digests, acknowledge outstanding
events, then reopen again. Check the original application output and
the two reads against the task. Retain the public reports without
private databases. Repeat with fresh sessions. Preserve failures and
record revised hypotheses before reruns.

Expect 46 stops per series, including 10 uncommitted observations,
20 pending events after a commit without acknowledgement and 10
repeat presentations to the application. Six controls should add no
event on the last arrival. Test old journals separately. Never invent
timing, issue new commands, resume link sessions or infer application
success from an unverified arrival. Model one serialized writer.
The scope excludes power failure, storage errors, multiple writers,
arbitrary application side effects and exactly-once presentation.

## Results on 2026-12-20

The [procedure and prediction task](recovery-exercise.md) were fixed at
`566d3ca58f3109c425693e9dcc70c5fff02e9cd0`. A separate context of the same
assistant received just the task. Its [C99 model](recovery.c) simulated
the commit boundary in memory. The [first output](recovery-first.txt)
was preserved before running the [process experiment](recovery_run.py).
It contains 46 lines, 2,327 bytes, SHA-256
`a007b58a63c8c02f294bde8e88172268f948875f37277580ed1f951bec5e8f5d`.
The original compiler was Apple clang 21.0.0 on Darwin arm64.

The first sender series used `8354d91b5eef26c378a33b7ce396f3d7e3d4a348`.
The repeat used a temporary combination with #92 at
`bf1fa415fe752475c29f78a5c92c118b63a3a2cb` and regenerated the same
effective local contract reads. Both matched the original prediction
byte for byte. Each series used 46 separate child processes and 92
parent reopens. Counts below describe **one** series.

| Stop | Trials | Pending on reopen | Already presented and presented again |
| --- | ---: | ---: | ---: |
| Within the receipt transaction | 10 | 0 | 0 |
| Committed, application has yet to see it | 10 | 10 | 0 |
| Application saw it, acknowledgement still volatile | 10 | 10 | 10 |
| Acknowledgement committed | 10 | 0 | 0 |
| Duplicate, older phase or refused arrival | 6 | 0 | 0 |

All ten interrupted transactions left the previous state intact.
All twenty pending notifications were consumed on recovery. After
acknowledgement, every second reopen retained both reports with an
empty queue. The repeated event used the same sender, message ID and
phase. An application that performs side effects needs its own durable
deduplication or an atomic transaction linking those effects to receipt
consumption. This experiment measured notification visibility on a pipe.

* In case 3 the first X reply was timely. Stopping inside the later
  completion transaction left X accepted. Stopping after commit left
  X completed late, still with a timely first reply. Y was complete
  and timely in both observations.
* In case 31 the late X completion arrived while Y was waiting. After
  the sender stopped, Y was UNKNOWN, even when X had completed.
  No wait slot or session was restored. The client cannot infer from
  silence whether Y was delivered.
* Cases 59 and 60 retained a late X completion across an older
  ACCEPTED and a permission change respectively. Neither created a
  new notification. A receipt at the exact limit in case 15 was timely.

## Storage and limits

The [adapter](recovery.py) adds a private SQLite table and a temporary
trigger on the writer connection. It relies on the current
[BCP journal](../../bcp/journal.py) inserting a row only when the
recorded receipt advances. It excludes ERROR, which retains its
ordinary journal semantics. The local timing labels and pending key
are inserted inside the receipt transaction. Acknowledgement clears
only that key. Use one serialized writer and this adapter for all
subsequent receipt writes. Validate that assumption again if the
journal implementation changes. No database representation is a
wire requirement for other implementations.

The [six storage controls](test_recovery.py) at
`9f0bbbc18c5cd357b47c8770cae43c5b8e88915c` cover legacy receipts, an
unknown clock, two sender scopes, errored and conflicting records,
and rollback on an injected local write failure. Old receipts are
available for polling with unknown time and no synthetic notification.
Without a same-clock deadline a new completion gets unknown time too.
An ERROR alone gives no affirmative receipt phase in this view.
Retention is unbounded in the lab. No production migration, storage
capacity, power loss, real transport delay, live chain or independent
implementation is established here.
