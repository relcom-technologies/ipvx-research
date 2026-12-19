# ROUTE-009 · An application request during route expiry

## Question and limits

Baseline `cd8bce94157369bc962fdc062742b5b91c30b688`. The [rejoin series](rejoin-method.md)
queried both selectors during a gap. Can an endpoint accept one block
then, avoid sending it prematurely and either start it once on a fresh
authorized path or discard it permanently? This is a local candidate
under one endpoint lock. It adds no wire field or peer obligation.
A deadline bounds the start of transmission. Completion and retry
retain the ROUTE-004 timers. Use synthetic inputs only.

## Procedure frozen before execution

Run the late [rejoin schedule](rejoin-exercise.md) through block 10.
Use primary index 1, backup indices 1 and 2 (opposite origins), both
initial omissions (DATA and RECEIPT) and each of the three placement
rotations. Keep the 42 fresh public registrations, 14 active participants,
14 links, four project-owned router processes and one forced replacement per
trial. Use the same WebAssembly image as rejoin. All times below are
modeled monotonic microseconds. The experiment has one operator.

1. At 6,500,001 require no eligible route in either direction. Offer
   block 11 from the active sender (32-byte message ID, 208 bytes of
   application data). Keep a single immutable volatile request with an
   exclusive absolute deadline, at most 250,000 µs after submission.
   A second offer must leave the first intact. Poll at 6,625,000.
2. Hold no route reservation. Recheck trusted time, state, saved
   checkpoint and the same endpoint and connection context under the
   local lock. For this short experiment discard on any change of the
   packet or latest snapshot. Require a live connection at submission.
   The route selector and FreshReturn still authorize the entire path
   on each attempt. Only NO_AUTHORIZED_ROUTE from initial selection
   permits waiting. No unrelated rejection extends the deadline.
3. At 6,750,000 deliver both fresh announcements in the existing order.
   Apply any same-tick cancellation before dispatch. Poll immediately.
   The six cases per placement, direction and omission are as follows.

| Case | Deadline | Local input | Expected outcome |
| --- | ---: | --- | --- |
| before | 6,750,001 | trusted, unchanged | one exchange on primary |
| equal | 6,750,000 | trusted, unchanged | expired |
| after | 6,749,999 | trusted, unchanged | expired |
| cancel | 6,750,001 | cancel at 6,750,000 | cancelled |
| withdraw | 6,750,001 | advance the sender's synthetic latest checkpoint and withdraw its connection before the poll at 6,625,000 | discarded during gap |
| clock | 6,750,001 | clock untrusted at 6,625,000 only | discarded during gap |

4. Poll again at the same tick and at 7,000,000. Require an empty
   slot. Omit the old reverse control exchange in every case. Check
   that no waiting or discarded operation consumes a DATA sequence,
   starts a receipt timer, writes application journal rows or emits
   frames. Checkpoint bookkeeping and the scheduled ROUTE sends are
   separate. For a start verify the original ID, plaintext, one
   journaled request, one delivery and one authenticated completion.
   Require all prior bytes and journal entries to match in every trial.
5. Freeze the first run including any failure. Read each recording as
   data in a separate replay, compare normalized histories across
   rotations and repeat with new keys. Recheck current and stacked
   branches. Record any failure and revised hypothesis before rerunning.

Expect 72 restarts, 288 clean final exits and 6,048 distinct public
keys per series. The 12 starts and 60 discards should yield 876
completed exchanges. With DATA loss expect 264 sends plus 14 on a start.
With RECEIPT loss expect 271 plus 14. Total 19,428 sends with 72 omitted
receives. The public reader can verify scheduled sends, signatures and
paths. Only local observations distinguish a cancellation from expiry,
a policy change or a clock failure. No live registry, physical timing,
independent operator, persistent queue or general liveness claim.
