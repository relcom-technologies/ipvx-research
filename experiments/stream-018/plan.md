# STREAM-018 · Whose clock can stop a queued item?

Baseline [STREAM-017](../stream-017/README.md) at
`f8502403408a5a33cf8941306958e8085e3aea92`. The opening controller previously
tested one age ceiling. Now each alternate participant has a separate
monotonic origin, registry reader, one-slot queue and native decision
process. Test whether a local invalidation stops release even when
the prior grant and the other seven participants still allow it.

Freeze the [local byte contract](profile.md), this plan and the
portable input histories before collecting the series. Build separate
C99 and Go responders from the contract. Check their bytes and exit
codes against a third, Python model. Include truncated records, grants,
state substitutions, lost time trust, positive and negative offsets,
queue lifecycle, all rejection codes and terminal closure. Export
separate input and reviewer kits. These are project implementations,
not outside authorship or conformance approval.

## Series

Use the original 42-identity, 52-link fixture, freshly opened paths,
two real file processes, twelve C relay instances and a private
binary pipe to each of eight decision processes. The eight readers
run in one driver with separate state. No network, external service,
real registry, wallet, live adapter or host configuration change.
Use a 20-second watchdog per case, files of 43,520 bytes and one
trial at a time. Stop on any unexpected outcome. Preserve failure
records and document the cause before any replacement series.

Use Python sender 2 first and Go sender 1 second. For each direction
run these rows in order. Alternate path indices run from 0 (sender)
to 7 (receiver). For sender 1 use C on even indices, Go on odd ones.
For sender 2 reverse the languages. D4 is index 4 on the second
repeated DATA, A4 index 3 on the repeated ACK. R and S denote
endpoint queues, before handing the second DATA to the receiver
or the ACK to the sender. All actions refer to the alternate.

| Case | Local change between HOLD and RELEASE | Code | Crossings | Sender |
| --- | --- | ---: | ---: | --- |
| steady | D4 reads the unchanged signed view | 0 | 287 | confirmed |
| last | D4 has one whole microsecond left | 0 | 287 | confirmed |
| fraction | D4 has 999 ns left | 6 | 277 | stopped |
| stale | D4 reaches the stale UTC second | 6 | 277 | stopped |
| drift | D4 loses time trust | 3 | 277 | stopped |
| read-data | D4 fails a required read | 4 | 277 | stopped |
| read-ack | A4 fails a required read | 4 | 284 | stopped |
| read-rx | R fails a required read | 4 | 280 | stopped |
| read-tx | S fails a required read | 4 | 287 | stopped |
| notice-data | D4 reads the signed withdrawal | 5 | 277 | stopped |
| notice-ack | A4 reads the signed withdrawal | 5 | 284 | stopped |

## Fixed observations

1. Reuse the STREAM-017 older header, setup, four initial batches,
   lost primary digest ACK and disconnected 20-node site. Issue
   the same synthetic withdrawal at 3.5 s. Deliver it only on a
   designated notice read. Reuse the five signed refreshes and
   the opening grant of four seconds. Submit the first four
   extensions locally after the 14th ingress of each round and
   OBSERVE without a grant at the fifth. Require all eight local
   checks before using the renewed path.
2. For participant i use O = 3 × 10^18 − i × 3 × 10^17 + 97i ns.
   At elapsed microsecond t set M = O + 1000t and
   W = 2 × 10^18 + 1000 × (2040320 + t) − 100i ns. Hence initial
   H = 8,959,680 µs in each domain. Supply only that participant's
   samples to each process. Give each reader a separate verified
   copy of the signed view. No clock translation via a remote node.
3. At t = 8,600,000 repeat the final two blocks. Gate each outgoing
   frame and final endpoint input at all eight positions, one item at
   a time. At each relay authenticate the input and construct the next
   frame before HOLD. A blocked item yields no next crossing. Retain
   the submitted ACK in the record if it never leaves a queue.
4. Force a required read at the indicated position. Inject a read error
   only in read-* rows. In last, fraction, stale and drift add respectively
   359,679,000 + 100i, 359,679,001 + 100i, 359,680,000 + 100i or
   5,000,000,001 ns to that reader's W for the remainder of the run.
   Use native age checks even if the Python reader already sees stale
   state. Check both path permissions, including the original DATA
   permission for an ACK. Immediately after the target decision probe
   all eight at the same tick. The refusing gate must be CLOSED,
   the other seven still current. In both controls all eight must pass.
5. For the two successful rows process the final ACK at H−1 on the
   sender. At H close the file workers. A partially compared retry
   must refuse completion. Require the exact input file in all cases.
   Reconstruct both captures, signed views, every HOLD token, read
   outcome, process response and file worker command from the retained
   ledgers. Mutate private copies to check that replay fails closed.

All ticks are synthetic. Per-participant readers share a single lab
scheduler. This cannot measure time to finality, clock synchronization
on real machines or simultaneous output and invalidation on a live link.
