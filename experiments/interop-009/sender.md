# INTEROP-009 · File sender decisions

Implement a sender from this document and [cases.json](cases.json) alone.
The SHA-256 of that file, including its final newline, is
`04b230e0c8fec34cca57d2ac6cfdf109f06758570b6ec72760b9a5c9947931fe`.
This optional exercise checks decisions after admission and authentication.
An application already holds a source file of `total` bytes and its digest
`sha256`. The inputs describe acknowledgement contents after the caller
has verified their framing and authenticity. You need no key, network,
file contents or external service. No real time passes in this exercise.

## Inputs and initial state

The UTF-8 object has integer `schema` 1, `total` 40,961, a lowercase hex
`sha256` for the expected file and 50 ordered `cases`. Each has an integer
`id` and ordered `events`. Start fresh on lane 0 for each case. Lane 1 is
the alternate. Both grants expire at 4,000,000 microseconds. The clock
and the number of confirmed bytes C start at zero. No batch is pending.

Process each event exactly once in order. All times are integer microseconds.
Reject `now` smaller than the previous time across **either** lane.
Equality is allowed. All expiry times and ACK deadlines are exclusive.
No event happens implicitly, even when a deadline passes.

A batch starts at C and ends at E = min(C + 10,240, total), exclusive.
Offsets are byte positions. When E equals total this is the final batch.
Use elapsed time since the **first** send of this batch on any lane.

| Batch | Normal ACK deadline W | Recovery deadline R |
| --- | ---: | ---: |
| Intermediate | 1,000,000 | 2,000,000 |
| Final | 5,000,000 | 7,000,000 |

## Events

- `grant(now, lane, until)` may extend either lane. Require
  now < current expiry of that lane < until ≤ min(now + 4,500,000, 190,000,000).
  Set only that expiry. Return `GRANT`. A grant never restarts a timer.
- `send(now)` requires a live active lane, C < total and no outstanding
  ACK. For a new batch, start its clock now, including on lane 1. For a
  retry after a switch, require elapsed < R and keep the original clock.
  Emit the whole batch at offsets C, C + 1,280, … strictly below E.
  Begin waiting for an ACK and return `SEND`.
- `timeout(now)` requires an outstanding ACK on lane 0, W ≤ elapsed < R
  and a live lane 1. Lane 0 may have expired. Switch permanently to lane 1
  and clear the wait. Keep C unchanged and mark this batch for retry.
  Return `SWITCH`. The retry needs its own send event.
- `ack(now, lane, first, end, digest)` requires an outstanding ACK on
  the active, still live lane and `lane` must identify that lane.
  Require elapsed < R for a retry, elapsed < W otherwise. Require
  `first` = C and `end` = E. The `digest` must equal the file's `sha256`
  for a final ACK and the empty string otherwise. Advance C to E and
  clear the wait, retry flag and batch clock. Return `ACK`.
- `finish(now)` requires C = total and no outstanding ACK. Return
  `DONE`. There are no events after a successful finish.

On any failed condition return `STOP` without changing the last accepted
lane or C. Return `STOP` with that frozen state for every remaining event
in the case. Never emit offsets on failure. Only an accepted timeout can
change the lane. Only an accepted ACK can advance C.

## Return a JSON file

Submit `sender-answer.json` in UTF-8 up to 1,048,576 bytes. Use exactly
two fields, `cases_sha256` with the input digest above and `answers` in
case order. Each answer has exactly the original integer `id` and `steps`,
an array with one object per event in order. Duplicate names are invalid.
Use JSON integers for numbers. Each step has exactly these four fields.

| Field | Value after this event |
| --- | --- |
| `code` | `GRANT`, `SEND`, `SWITCH`, `ACK`, `DONE` or `STOP` |
| `lane` | Active lane, even when a grant concerned the other lane |
| `confirmed` | C in bytes |
| `offsets` | Array of emitted offsets in order for SEND, empty array otherwise |

The 509 events are fixed test inputs. A match does not establish that
a device performed network I/O, enforced a real grant or can interoperate
with another operator. Record the implementation and test conditions
separately. Do not send code, credentials or private data in the answer.
