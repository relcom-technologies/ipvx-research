# ROUTE-009 · Pending block across registry updates

## Procedure before execution

Baseline `665ae48bb0101290ed7c4280b3f258cfa093549a`. The [first outbox](gap-method.md)
discards an unsent block at every change of either registry snapshot.
Compare it with a candidate which pins the packet snapshot C and both
directional grants, and rechecks them against the latest trusted L
on every wake. The question is whether unrelated progress of L can
preserve an application request without carrying it across an observed
change in the rights used for DATA or its RECEIPT. No wire changes.

Use the same [late gap schedule](gap-method.md#procedure-frozen-before-execution)
through the offer at 6,500,001 µs, with deadline 6,750,001. One sender
holds the request under the same lock as its flow, journal and routes.
Apply synthetic updates at the sender only, in the order below. Use
the same endpoint for both checks on a request. Validate each new
snapshot and advance the saved checkpoint before making it available
to the application. Do not copy new permissions into C.

* At 6,625,000 publish the first update and poll while both routes
  are unavailable. A missing route alone may leave work pending.
* At 6,750,000 deliver the two fresh route announcements in the
  previous order. Publish the second update **before** dispatch.
  Check the selected path again, without any further announcements.
  Finish a started exchange with ordinary signed DATA, independent
  authorization at the receiver and a matching authenticated receipt.
* Poll again at the same tick and at 7,000,000. Require no further
  emission. Check counters, bytes, original request, receipt and
  delivery rows, prior transfers and final process exits.

| Case | First update | Second update | Original | Paired grants |
| --- | --- | --- | --- | --- |
| same | none | none | start | start |
| advance | L advances 32 heights with unchanged contents | none | discard | start |
| enroll | register unconnected node 43 | register unconnected node 44 | discard | start |
| forward | none | withdraw DATA connection | discard | discard |
| reverse | none | withdraw RECEIPT connection | discard | discard |
| owner | none | transfer destination ownership | discard | discard |
| edge | none | withdraw the central reverse edge on the restored path | discard | discard |
| unused | none | withdraw a central edge outside both paths but listed by the grants | discard | discard |

Both permission lists in this synthetic topology cover all 104 directed
edges. Losing an edge from a list changes its effective connection even
if the connection's version stays fixed. The [contract interface](../../contracts/bcp02/README.md)
permits at most 64 edges per stored grant. These fixtures cannot establish
a deployment of this topology on that contract. Additional registrations
are public fixed fixtures outside the fresh 42-node roster. An L height
jump models trusted ancestry, not a measured finality interval.

For each of three mixed rotations, two origins (primary 1, backups 1
and 2), and DATA or RECEIPT omission, run each case with both policies
using separate fresh participants. Use 192 trials, exactly one owned
router replacement and four clean final exits per trial. Expect 12
starts for the original and 36 for the candidate, 144 discards, 2,352
completed exchanges including earlier traffic, 52,032 Ethernet sends
and 16,128 fresh public keys. Freeze any failure before a revised run.
Compare a second set on the stacked branch and verify normalized histories
with an offline reader. Distinguish the controller's local declarations
from properties of the signed frames.

The assessment concerns observed states under the existing trusted
adapter assumptions, including monotone epochs and rule versions. It
does not determine unseen transitions between reads, change the existing
admission profile, require consecutive block numbers, or establish that a
peer has the same latest state. Preserve the original outbox and C99
exercise for comparison.
