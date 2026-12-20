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
