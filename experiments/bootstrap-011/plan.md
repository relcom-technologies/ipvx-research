# BOOTSTRAP-011 · Renew while connected and recover several missing heights

## Why

[010](../bootstrap-010/README.md) measured one withdrawal with a single
successor. Test whether a relay can keep using permission through multiple
renewals and recover across a gap without releasing traffic under a newer
but still superseded grant. Keep BCP 0.2 and all earlier profiles unchanged.

## Procedure frozen before measurement

Use two new public test deployments. In one, withdraw 1 to 2. In the other,
withdraw 2 to 1. In each, exercise both relay slots 3 and 4, with distinct
sessions and journals per path. Use only disposable keys, local pipes, SQLite,
memory sinks and an exact synthetic clock. Do not access any network, VM or
wallet. One operator commissions the four signing workers with a fixed test
schedule before issuing the first state. Issue the actual IXU2 frames in order.
This simulates a renewal service under a preapproved plan.

Publish eight signed IXB1 statements H1..H8 at offsets 0, 3, 6, 9, 12, 15,
18 and 21 seconds. H1 has four signatures. For H2..H8 omit slots 1, 2, 3,
4, 1, 2, 3 respectively. Bind each to the preceding signed identity. Keep
the H1 device keys and name proofs. H1..H5 allow both directions. H6..H8
withdraw the selected direction. Give the relay individual addressed frames
only. Keep both endpoints on H1 to test requests from old peers. Use the
existing 4500 ms local test limit counted from signed UTC seconds. Route
advertisements expire independently. Refresh them in active windows and
use the original sessions.

At offset zero hold a first DATA item. After installing H2 require the old
ticket to be stale even with unchanged policy. A repeat must find no ticket.
Probe both directions with fresh authenticated DATA and verify actual
delivery and contents at the receiver for each permitted item. Refusals
must leave no DATA egress. Include these three schedules per relay and
deployment, twelve paths in total.

| Schedule | Missing before repair | Live advertisement at repair |
| --- | --- | --- |
| continuous | none | all eight in order |
| two-gaps | H3 and H4, later H6 and H7 | H5, later H8 |
| hidden | H4 and H5 | H6 |

Use paired probes at 3001, 4499, 4500, 5999, 6000, 7499, 7500, 9000,
10499, 10500, 11999, 12011, 14999, 15000, 16499, 16500, 18000, 20999,
21011, 23999, 25499 and 25500 ms. At 15000 on the hidden schedule the
first repair probe also serves as the ordinary probe. Refresh routes at
3000, 7499, 12010, 16499 and 21010 ms on continuous and two-gaps paths.
Use 3000, 7499, 10499, 15010, 19500 and 24000 ms on hidden paths. Process
an update before renewal, renewal before any probe at the same tick.

At each repair instant T, the new complete advertisement Hn arrives two
missing heights ahead of the installed state. Process these operations,
each followed by a fresh probe in **both** directions.

| Offset from T, ms | Operation | Expected |
| ---: | --- | --- |
| 0 | Verify Hn and retain the target, refuse the gap | UNAVAILABLE |
| 1 | Close and reopen the head and target stores | UNAVAILABLE |
| 2 | Install H(n−2) from the public copy | UNAVAILABLE |
| 3 | Install H(n−1) from the public copy | UNAVAILABLE |
| 4 | Hn missing the final proof byte | UNAVAILABLE |
| 5 | Reopen again with Hn stored and H(n−1) installed | UNAVAILABLE |
| 6 | Install complete Hn from the copy | Apply Hn policy |
| 7 | Attempt H(n−1) rollback | Refuse rollback, keep Hn policy |

In particular the H5 grant during recovery toward H6 is younger than 4500 ms.
Even a newly admitted packet must wait for H6. A local cache process may
supply public material only. Validate every successor and its support at
the receiving relay. A forged or malformed unsigned announcement must not
advance the remembered target. Keep a conflicting verified identity locked
out. Check these rules with separate local tests.

Expect unchanged permissions to survive the first deadline under continuous
renewal. Without an update, stop at exactly the current deadline. When H6
is unseen and H5 still current a packet may still pass. Record that exposure.
Stop both directions at 25500 ms with no H9. Retain the first outcome and
any failures, document corrections before rerunning. Reconstruct the signed
chain, schedules, policy, control and data bytes independently of signer
storage. Compare results with actual observations.

These trials do not establish clock synchronization, independent authorities,
durability under host rollback, power failure, device performance, registry
finality or any new protocol requirement. They cannot establish a release.
