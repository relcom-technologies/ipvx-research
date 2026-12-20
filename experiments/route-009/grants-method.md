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

## Observed comparison

Procedure `c0308eb0fcfe2b9f02e36746eaee90f6e5ed84b3`, implementation
`44300efd85c4c1a3e82de74a33b0bf5eed6b89ed`. The [first run](grant-first.json)
used the source branch. A second used the same code combined locally
with `bd86a6366842ac8ed24cac4a889eff6310ff4d09`. Both ran on Darwin arm64
with Python 3.13.1, cryptography 50.0.2, Node.js 22.20.0, Go 1.26.4
and the existing placement module with SHA-256
`558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a`.

Each cell below counts starts with matching receipts out of 12 trials
per policy, **per series**. All counts matched in the repeat.

| Observed update | Original | Paired grants |
| --- | ---: | ---: |
| No change | 12 | 12 |
| Height only | 0 | 12 |
| New unconnected registrations | 0 | 12 |
| DATA grant withdrawn | 0 | 0 |
| RECEIPT grant withdrawn | 0 | 0 |
| Destination owner changed | 0 | 0 |
| Reverse edge withdrawn on the primary | 0 | 0 |
| Listed edge withdrawn outside the selected paths | 0 | 0 |

In each series the [candidate](grants.py) retained 24 additional
requests through unrelated updates. It delivered all 36 eligible
blocks once. Both policies refused the 60 rights changes each. All
192 trials had one process replacement, one missing receive and
four clean final exits. The 96 earlier receipt omissions yielded
96 duplicate receptions without duplicate writes. Each series recorded
52,032 sends (61,575,072 bytes including 287,040 omitted bytes) and
2,352 completed exchanges. Across both series the reader found
32,256 distinct public keys in the initial rosters. The two fixed
registration examples are excluded.

The [trial](grant_trial.py) captures one complete exchange history and
local decisions per case. The [reader](grant_review.py) reconstructs
the declared updates under the same [synthetic transition rules](grant_updates.py),
checks both directions of the final authorization against L at the
sender and replays all signed frames. The [series check](grant_series.py)
separately compares declarations, the two full checkpoint encodings,
placement, byte counts and normalized histories. The raw hashes below
differ because the trial keys are fresh. See the [review instructions](grant-tools.md)
for the manifest definition.

| SHA-256 | First | Repeat |
| --- | --- | --- |
| Recordings manifest | `8fb9f618a03f5af19222414ed5fdc440ac8750028f9049f3e7157e393d23fea1` | `d4b5f9e35fda8497da6c99ac60e417576d34858866a37c23f7246e6af04970a4` |
| Local declarations | `21bb1f520e7f675b4f35840c00fd0e58fcf187aa9846968884714433760c58ce` | `b3c59e18812d234991966da5f53f389086ff6b4f50a302a1cc5f3370d85641e3` |

### Scope of the candidate

The application supplies a specific reverse connection for the phase-2
receipt. The [prior checks](gap.py) for the sender's active identity,
recipient, trusted time, journal and forward grant still apply. The
new binding keeps the full packet snapshot and both grant IDs and
their versions. Each grant, including its effective allowed edge set,
must equal its packet version in the latest observed state. For this
profile DATA needs 224 bytes and the receipt needs 186 bytes including
tags. Before the start, every hop must permit that return along the
selected path. The destination independently selects and authorizes
the receipt. A local permission check cannot promise delivery.

If the grants remain current but the selected path cannot return
the receipt, the candidate waits within the original deadline. It
does not search all other forward routes for a better pair. Publication,
selection, request start and emission must be serialized. A sender's
own observed state is the scope of this result. The application cannot
use this rule to retract data in flight. Any loss of permission consumes
the waiting slot. A new request needs a new application decision.

The [tests](test_grants.py) include a height jump, absent ancestry
evidence, checkpoint rollback, a changed C, grant version and membership
changes, deadline equality and the 185/186-byte return edge boundary.
The earlier 72-trial comparison and both C99 assignment archives still
match their original results. The C99 exercise continues to model only
the original policy. See the [effective-contract experiment](grant-evm-method.md)
for the separate case of a truly unlisted edge.
