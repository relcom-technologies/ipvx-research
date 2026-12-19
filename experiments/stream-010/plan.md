# STREAM-010 · Withdrawing permission while an IXO3 transfer is queued

## Question

When a relay has already accepted a batch or an ACK, does a signed
change stop it from forwarding that traffic? Can the same relay at
the same position release the queue and finish when both rights are
preserved? Bind both tests to a real [IXO3 opening](../stream-006/opening.md)
and [revision-aware controller](../stream-009/README.md).

## Scope

Use the [STREAM-004](../stream-004/README.md) private Linux ARM64 lab.
Use a fresh disposable container per case, no external network, no host
mount, read-only root, no new privileges, 4 CPUs, 512 MiB of memory,
192 tasks, 80 MiB of temporary storage and 16 MiB for the executable.
Use NET_ADMIN and NET_RAW only to create 52 virtual Ethernet pairs,
prebind sockets, check the interfaces and tear them down. Drop worker
and driver capabilities before processing protocol inputs. Require no
IP addresses on the trial links. Limit each run to 75 seconds with a
65-second driver guard. No real credentials, external registry or
transaction. Treat all captures as readable test fixtures.

Keep one operator, a synthetic registry, 42 BCP identities and 52
neighbour sessions. Select the same two internally disjoint seven-hop
routes. Carry both requests and both receipts through BCP over Ethernet.
Validate the ordered contexts and all four keys before releasing the
file metadata. Use the [STREAM-007](../stream-007/README.md) 40,961-byte
object with SHA-256
`d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e`.
Run Go at node 1, Python at node 2 and twelve Go transit workers.
Only the sender gets the seed. Only the endpoints get the file digest
and content keys. The receiver verifies opaque bytes.

## Fixed sequence

Execute the [matrix](matrix.py) in order, sources 1 then 2, active
lanes 0 then 1, held DATA then ACK, decisions keep, data, ack. Run
24 independent openings. Capture and verify each case before starting
the next. Stop at the first discrepancy and retain the output and
reason. Commit a correction before attempting the failed case again.
Never overwrite a capture or silently replace a failed attempt.

1. Establish 320 BCP frames through the second receipt. Renew both
   lanes with 14 signed advertisements per lane. Give all workers a
   revision 1 grant ending at the earlier of the two expiries, each
   4.5 seconds after its renewal started. Finish both renewals within
   500 ms of the first start. Complete batch one on the primary and
   batch two on the selected active route.
2. On batch three, starting at offset 20,480, authenticate and queue
   either eight DATA frames or the returning ACK at node 7 on lane 0
   or 27 on lane 1. Keep all links up. Do not start a new transfer.
3. Start the measurement before signing a local IXR4 successor. Bind
   both ordered IXO3 contexts and the original packet checkpoint.
   Reconstruct and install the new latest view at all 42 controller
   cores, leaving the packet checkpoint fixed. Only the source gets the
   signed bytes from the driver. Send one copy over each seven-hop
   path. Require all 14 workers to apply the change and the receiver
   to verify the identical second copy. Notices use the live link and
   its sequence even when bulk transmission is forbidden.
4. Require an explicit stale-grant result at all 14 workers before
   trying either renewal. Verify that even a keep decision invalidates
   the old revision. Try both routes. If both rights remain, require
   28 fresh BCP frames and a revision 2 grant on every worker ending at
   the earlier new expiry. Require strict extension while the original
   deadline remains live. Under either withdrawal require both renewal
   attempts to fail without a new advertisement or grant.
5. Probe all workers with the old signed record. No rollback is
   permitted. Request release at the holding relay. Under keep the
   queue must continue on the same connection. Require five ACKs and
   verified file contents at the receiver, sender and driver. Under
   either withdrawal require the holding relay to refuse release
   and discard its queue. Require both sender permission checks to
   refuse and no subsequent bulk traffic. The sender already has an
   outstanding batch. These checks do not prove a separate retry.
6. Bound observation, renewal decisions, probes, release and denied
   send checks by 500,000 µs after issuance starts. Require every
   command including finish before the original common deadline.
   Reject partial or expired evidence. Reopen and verify the exact
   prefix at the driver even when the file is incomplete.

## Predicted counts per case

Each frame is counted once per directed edge, including the final
ingress at a holding relay. Worker counts include 14 IXR4 notices.
BCP counts are separate. Either withdrawal applies to both routes.
The first column gives the source when it matters.

| Source | Decision | Held | Confirmed bytes | Stored bytes | BCP | Worker frames | Worker Ethernet bytes |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Either | keep | either | 40,961 | 40,961 | 376 | 280 | 330,113 |
| 1 | data or ack | DATA | 20,480 | 20,480 | 348 | 164 | 201,234 |
| 2 | data or ack | DATA | 20,480 | 20,480 | 348 | 172 | 212,578 |
| 1 | data or ack | ACK | 20,480 | 30,720 | 348 | 200 | 247,162 |
| 2 | data or ack | ACK | 20,480 | 30,720 | 348 | 199 | 247,024 |

Expect 8,576 BCP frames, 5,180 worker frames and 6,272,896 worker
Ethernet bytes. Retain all control and worker ingress. Recheck each hop,
signature, grant, command, digest and byte range, both ends of all
worker links, all 104 interface deltas per case, no reported drops
and link removal. No final digest ACK is permitted on a withdrawn file.

This scheduled experiment separates a queued release from expiry and
relay failure. It does not measure asynchronous revocation races,
missed notices, registry finality, independently operated devices
or traffic that had already left the relay before it learned the change.
