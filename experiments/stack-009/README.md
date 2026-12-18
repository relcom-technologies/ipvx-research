# STACK-009 · Timed route renewal during variable traffic

Experiment plan before measurements. This tests the same five-second
local route cache that stopped a [STACK-008](../stack-008/README.md)
transfer before the first fixed-size renewal. The endpoint sending
the file also initiates renewal while the application is idle.
This is a candidate full-frame lab behavior. BCP 0.2 is unchanged.

## Procedure for the two-path lab

Keep the closed command pipes, four Linux processes, synthetic issuer,
test keys, two relays, resource limits and autonomous failover rules
of [STACK-007](../stack-007/README.md). Use monotonic time only for the
local renewal timer. Never reset a route lifetime for a local send.
Continue to require fresh signed announcements, a live authenticated
session, a permitted path and the current policy on each use.

1. At activation set a deadline 1,500 ms ahead. When due, stop adding
   **new** requests. Existing requests keep their own retry timers.
   At an empty send window, send one fresh signed route per available
   relay. The other endpoint validates the complete set of routes and
   advertises its own fresh signed paths back. Relays extend the
   advertisements normally. Resume after checking all responses. Record
   the phase, confirmed chunk count, start and finish in milliseconds.
   Set the next deadline 1,500 ms after completion. No catch-up bursts.
   Require completion within 350 ms of the deadline or fail the trial.
   One lost response can stop this experiment. No authority is extended.
2. Independently of that policy the test application offers data in
   bursts. Close the application window after the first k−24 chunks
   (k is half the chunk count rounded down). Pause for 5,400 ms after
   all those chunks are confirmed. Keep the route timer running.
   Resume and lose the same eight requests at R as in STACK-007.
   Require overlap with prior requests and full recovery over S within
   two seconds. A timer that comes due while awaiting those receipts
   may drain directly into the signed checkpoint transition.
3. Discard all old sessions and routes at the checkpoint change.
   Restart the timer on receipt of the verified replacement route.
   In this phase pause again after confirming eight more chunks.
   Resume after 5,400 ms and finish the transfer. Each application
   pause must include at least three successful renewals with zero
   new chunks. Reject further traffic after signed withdrawal.
4. Allow 40 renewal rounds across the two phases within the existing
   60-second run. Require eight additional signed route frames for each
   pre-failure round and four for each post-transition round. Base
   counts excluding timed rounds are 307 or 31,299 data-link frames
   and 18 issuer frames. Check every hop sequence, signature, nonce,
   renewal position, loss, signed endpoint digest and interface counter.
   Require no kernel drops. A tap records observation time. Independent
   direction queues need not be observed in send order.

A is Go and B is Python. Run the following trials in order. The other
relay always runs the other language. A carrier failure lowers the R
links after exit. Silent failure leaves the links up.

| Sender | Go relay | R failure | Bytes |
|---|---|---|---:|
| A | R | carrier | 8193 |
| B | S | silent | 8193 |
| A | S | silent | 8193 |
| B | R | carrier | 8193 |
| A | R | carrier | 1000000 |
| B | S | silent | 1000000 |

Stop at the first failed trial. Keep incomplete traces separate and
document the failure and revised hypothesis before repeating.
Include a controlled-clock expiry check without refresh. This is a
one-operator test of route liveness, independent of registry finality.
It does not establish a general peering or congestion policy.

The first controlled-clock test expected an eight-slot burst immediately
after eight acknowledgements. The existing additive growth thresholds
are 1, 3, 6 and 10. The corrected test requires four slots at this
point and checks that renewal itself supplies no additional credit.
The eight-request requirement still applies later at R's exit.
