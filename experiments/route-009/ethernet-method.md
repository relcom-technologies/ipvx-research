# ROUTE-009 delayed replies on local Ethernet

## Procedure fixed before trials

Start at `2819ba1dc843be9a29b924c993b74705f1cabd52`. The [queue experiment](late-method.md)
controls the arrival time at each worker. Here we ask whether the Python
router reaches the same decision with separate processes, a real monotonic
clock and private Linux Ethernet pairs. Reuse the [ROUTE-008 lab](../route-008/README.md)
and [ROUTE-003 build](../route-003/README.md), with the candidate in
[node9.py](node9.py) unchanged. The earlier image was absent locally.
The new Linux ARM64 image ID is
`sha256:1a6f403b24bb861d17c224770e7bd10c90404d2a94dac40448150fb0b22c2f0a`.

Use a fresh disposable container per trial. No external network, host
mounts, IP on test links, wallets, live identities, registry operations
or service credentials. Keep the read-only root, 96 MiB temporary space,
4 CPUs, 2560 MiB memory, 192 tasks, 88 s timeout plus 2 s termination
allowance and only the two network capabilities inside the container.
No privileged CI job. Only the offline reading of public evidence is
suitable for ordinary CI.

Run in this order, outer loop first.

1. Restart 7 (`single`), 13 (`passive`), then both (`cross`). The
   initiator on 7–13 is 13 in passive and 7 otherwise.
2. Defer the first replacement CHALLENGE, then in a separate run defer
   the first replacement CONFIRM. Retain all other inputs. Keep the
   scheduled outages, route advertisements and application timers.
3. In `pending`, deliver the original bytes immediately after the local
   transmission opening attempt two (HELLO for CHALLENGE, CHALLENGE for
   CONFIRM), before processing its reply. In `installed`, deliver
   immediately after the short return ROUTE on the new session at
   that receiver. Its direction is receive for delayed CHALLENGE and
   transmit for delayed CONFIRM.

This is a receiver-side input queue. A tap and a signed rx record refer
to the original Ethernet arrival. Record defer, resume and the resulting
decision separately with the digest of that frame. Do not invent a
second wire receipt, reset timers, inject replacement frames or tell the
router how to recover. The test shim calls the same receive path at the
actual presentation time. Require exactly one superseded disposition
and no response or change to the current attempt, session or readiness.
Keep presentation inside the original five-second attempt lifetime.
An unexpected result fails the trial. Preserve failures and record the
revised hypothesis before another run.

## Acceptance

Require all 12 captures with 42 new public key pairs per trial and the
same isolation, link counters, tap, signed logs, six waves, application
deadlines and old-session checks as ROUTE-008. Require 52 initial links
by 8.8 s, return proof by 20.95 s for unaffected retries and 23.95 s on
the target, exactly one retry there, zero kernel drops, no intentional
loss and no unaccounted traffic. A delayed CHALLENGE suppresses the first
CONFIRM entirely. A delayed CONFIRM has been sent once, with the initiator
temporarily provisional. Check both cases against their respective first
attempts, validate the original signature again at presentation and require
the second session at both ends. Require the final DATA and RECEIPT in
both directions on that session. Expect six completed exchanges and two
initial refusals per run. Replay all signed node histories and verify the
observed forwarding choices, not just endpoint counts.

Publish aggregate timings, digests and bounded public evidence for offline
review. Synthetic packet clocks, process termination as reported by a
local watchdog, one operator, one Python implementation on virtual links
and two selected delivery instants cannot establish hardware timing,
independent operation, arbitrary reordering or acceptance of a standard.
