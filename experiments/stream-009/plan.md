# STREAM-009 · Checking renewal after a signed local policy change

## Question

Can an IXO3 controller stop using both routes when one permission
changes while earlier grants still have time left? Can it still refresh
the same routes when the next checkpoint explicitly preserves both
permissions? Keep this step separate from bulk forwarding.

[STREAM-007](../stream-007/README.md) held the packet and latest
checkpoints equal. [STREAM-004](../stream-004/README.md) distributed
signed changes to bulk workers under one deadline and never attempted
a subsequent BCP renewal. Combining those assumptions without checking
the controller could either reject a valid successor or leave the
renewal decision on the old state.

## Fixed controls

Use the in-memory BCP circuit, public test identities, 42 logical cores,
52 neighbor sessions, synthetic time and the 40,961-byte STREAM-007
digest. No external service, registry, socket, worker or bulk file.
Use the actual verified IXO3 context pair in lane order and the
[IXR4 test issuer](../stream-004/policy.py). Never log content keys.

Run source 1 then 2, each with a fresh opening for each successor
in the order `keep`, `data`, `ack`. Require 320 opening and setup
frames followed by two grants of 14 frames each. Keep the packet
checkpoint pinned. Advance the latest view to the signed successor
on all cores together while both old grants are still live. Check the
installed view against the independently reconstructed test registry.

For each path probe the BCP opening and bulk sizes in both directions
before and after the change. Use 144 and 1,308 bytes for DATA, 154 on
the primary or 186 on the alternate and 60 for the reverse ACK.
The table specifies the expected decisions on **each** lane.

| Successor | DATA | ACK | Old grant usable | Fresh grant available | Final BCP frames |
| --- | --- | --- | --- | --- | ---: |
| keep | yes | yes | no | yes | 376 |
| data | no | yes | no | no | 348 |
| ack | yes | no | no | no | 348 |

For this proposed serialized controller, grants are local records.
A successor invalidates prior records even when it preserves the
permissions. A usable file transfer needs **both** directions. Require
each denied renewal to refuse before emitting an advertisement, without
appending a grant. A successful renewal must work past the old expiry
and fail at its own exclusive deadline. Retain the original IXO3 pair.

## Verification and limits

Stop on the first mismatch. Record failures and corrections before a
new measurement. Compare only deterministic results across fresh
openings. Negative unit controls must reject altered notices, unrelated
contexts, replay and inconsistent views. This is a local check of the
controller's decision, with no wire allocation or distributed update
protocol. A passing result says nothing about a worker already holding
a frame, network delays, malicious issuers, registry finality, elapsed
time or an independently operated network.

## Preflight regression

Before the six-case measurement, the expiry test rejected the old grant
at its deadline but accepted it again after moving the simulated clock
back by one microsecond. The first implementation compared the time
only with the last incoming frame. No frame had arrived at expiry.
Track the latest checked controller time as well. Require the same
grant to stay unusable and reject renewal at the earlier time.
The [regression test](test_revision.py) preserves that sequence.
