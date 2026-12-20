# ROUTE-009 · Reporting after a sender stops

This offline task specifies the observable behaviour of one experimental
client. Use only this file. You may use any storage and implementation
language. No network, account, BCP code or other input is necessary.
Predict a text file before comparing with the process experiment.

## Inputs

Each row is a fresh run. The two commands have the same body, destination
and request digest. X and Y stand for distinct opaque message IDs scoped
to one sender. X starts at 0 µs. Its retry at 1000000 uses the original
ID and deadline. Start Y only if the row reaches 2100000. Stop at
the **last** listed event. Each time is in microseconds on the original
sender clock. A and C denote verified ACCEPTED and COMPLETED receipts.
A refusal is a local policy decision and supplies no receipt.

| Case | Receipt events in order |
| --- | --- |
| 3 | X A 1999999 |
| 3 | X A 1999999, Y C 2500000 |
| 3 | X A 1999999, Y C 2500000, X C 2750000 |
| 15 | X C 2000000 |
| 31 | X C 2250000 |
| 31 | X C 2250000, Y C 2500000, X C 2750000 |
| 59 | X C 2000001, X A 2400000 |
| 60 | X C 2000001, X refused 2400000, Y refused 2500000 |

Use sender 1 first, then sender 2 (add 80 to every case number).
Within each sender use table order. For each of the first five rows,
repeat from scratch with each of these stops in order.

1. `before` inside the last receipt transaction before commit.
2. `saved` after commit, before notifying the local application.
3. `shown` after the application observes the notification, before
   the sender records the application's acknowledgement.
4. `acked` after recording that acknowledgement.

The last three rows use one stop each, `control`, after processing the
last event. All earlier transactions, notifications and acknowledgements
finish before the next event.

## Rules

Record receipt phase, timing and outstanding notification atomically.
A receipt advances its own command from no receipt to A or C, or from
A to C. Ignore an older or equal phase. Time the first committed reply
and the first committed C separately. Each is `ok` through start + 2000000
inclusive and `late` thereafter. No sample is `-`. A missing clock for
a known phase would be `?`, never reconstructed from restart time.

On restart, discard all volatile work. A command never started is
`EMPTY`. A started command without a committed receipt is `UNKNOWN`.
There is no automatic resend. A pending notification is presented
again with the same (sender, ID, phase), including if the consumer saw
it before the stop. Acknowledge it and reopen once more. This last read
must give identical statuses and no pending notifications.

## Output

Write one ASCII line per stop, fields separated by one space, no header,
LF including the last line. Use decimal integers without leading zeros.

```text
case last_time stop X_state X_first X_completion Y_state Y_first Y_completion seen pending
```

States are `EMPTY`, `UNKNOWN`, `ACCEPTED` or `COMPLETED`. Count all
notifications observed by the application **before** the stop in
`seen`. For `pending`, use the ID and phase together (XA, XC, YA or YC)
for the notification on the first reopen, or `-` if none.
Keep the first output, source revision or digest and exact build and
run commands, even on a mismatch. Only share data for comparison.
