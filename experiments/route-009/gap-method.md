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

## Recorded outcomes

Procedure `9340ebbe80826f5cb8efb5ff23b689b8b6e92167`.
The first run used `d952dc6d9fcbfa09603019e5f8f37b820a7028b8`.
The second combined that code with the selector in the tree of
`eaed13be7b60765c68fab44c80cb8dc035508051`.
Both used the existing verified WebAssembly image, Python 3.13.1 with
cryptography 50.0.2, Go 1.26.4 and Node.js 22.20.0 on Darwin arm64.

Each of the six rows in the procedure was observed 12 times per
series. All 72 second offers were refused. No waiting block consumed
a send counter or created a request, delivery or receipt. All 12 starts
occurred after 249,999 µs of modeled wait, each followed by exactly
one delivery and one matching receipt. The receiver reconstructed 12
blocks in the started cases and 11 otherwise. Its journal matched
the sender's requests and receipts. The reverse sender completed its original block.
Each of 36 earlier receipt omissions caused one duplicate reception
without a second write. No later poll restarted an old request.

| Per series | Count |
| --- | ---: |
| Trials and replacements | 72 |
| Final clean process exits | 288 |
| Completed exchanges including setup traffic | 876 |
| Ethernet sends including 72 omitted receives | 19,428 |
| Ethernet bytes including 107,640 omitted bytes | 22,965,072 |
| Unique public keys | 6,048 |

The [standalone comparison](gap_series.py) at
`7fc6b9bc6173a88fcfca27784dad63fcc0a81188` replayed both sets, checked
12,096 distinct public keys across them and compared digests of the
normalized histories and controller declarations. Both matched the
[first summary](gap-first.json). The first reader archive SHA-256
is `663d700f0d6d606e567fef1f7448efefb1f2b080d3cfc259a6eb9d995f2a5f27`.
Read [the procedure](gap-tools.md) for the manifest format.
Keep the raw recordings separate from the source tree.

| Source | Recording manifest SHA-256 |
| --- | --- |
| First | `8d9b7d070bf888ebde3c8a6c8ae0d406bc78f4c71440de7f4058ab55e150abce` |
| Second | `73edef646d8512f93a218a6992777823f9196f5e11b2f917b7ec8ecf3829d44c` |
| Local CI rehearsal | `08f6dead9e80af8b045ef744615809d5499b67639677acbf8989fed992774723` |

A third local series used the five CI commands from the reviewer
revision combined with `59590472719d4a7915d776280ec13bcc1326b9dd`.
The per-series results matched again. The stack includes the newer
route selector. The reader archive SHA-256 on that tree is
`84b5caaa9018ef78112fc7673c282e687a3a46ad76aa01b8e4d596076fe27007`.
The original exercise archive remained unchanged.

### Interpretation

The proposed endpoint holds no route across a gap. It starts the
ROUTE-004 receipt timer at dispatch. The deadline is checked when
the application wakes. In the after case this was one microsecond
late. Cancellation was serialized before the same-tick wake.
These observations do not measure scheduling latency or concurrent
cancellation. Nothing here recalls an already transmitted frame.

Withdrawal advanced the sender's synthetic latest checkpoint.
The candidate drops a queued offer on **any** snapshot change, so
this run cannot isolate the effect of withdrawal alone. Two
[separate tests](test_gap.py) cover an already withdrawn connection
at submission and an unchanged grant at a later checkpoint. Each
case discarded the request. The cost of losing useful work on
unrelated registry updates remains open. Test that separately before
relaxing the rule. No registry query or transaction took place.

The public [frame replay](gap_review.py) verified eight distinct
schedules of interest across the two directions, two initial omissions
and two final wire outcomes. It cannot identify which of five local
decisions produced the same silence. The [local controller](gap_trial.py)
checked plaintext, journals, counters, replacement and exit. Other
implementations, authorities and physical links have yet to reproduce
this result.
