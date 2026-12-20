# STREAM-007 · IXO3 file recovery over virtual Ethernet

## Question

Can two different bulk endpoints use the file metadata and keys from a
real [IXO3 opening](../stream-006/opening.md), retain progress when a
forwarding process stops mid-batch and finish a billion-byte file over
the other authorized path? Keep all earlier IXO2 records and verifiers
available under their original profiles. This plan precedes the first
STREAM-007 transfer. It is an experiment with one operator.

## Setup and controls

Use the [STREAM-003](../stream-003/README.md) private Linux arm64 lab,
one disposable container per row. No external network or host mounts.
Require a read-only root, no new privileges, 4 CPUs, 2,560 MiB memory,
192 tasks, 1,380 MiB of temporary file storage and 16 MiB for the
executable. Use only NET_ADMIN and NET_RAW to set up 52 veth pairs
and prebind the sockets. Drop capabilities in the driver before any
protocol processing. No IP addresses or external routes. Limit each
case to 220 seconds including lab setup. Keep the 178 s driver guard,
190 s grant ceiling and 200 s session lifetime. Check scratch space
before creating the large destination. Do not retain the destination
or a second full object.

Use the 42 public test identities, 52 neighbour sessions and route
selection of ROUTE-003. Carry both OPEN requests and both receipts in
BCP over the selected Ethernet paths. Authenticate both directions and
all 28 opening frames with current policy. Require the exact ordered
context pair in the second receipt. Configure the two endpoints from
the validated pair only after both receipts match. Only the sending
worker receives the generator seed. The relays receive neither file
digest nor seed nor endpoint keys. This lab uses synthetic credentials
and test contents throughout. The test identities are public and the
captures must be treated as readable.

Follow the [INTEROP-008 object recipe](../interop-008/transfer-plan.md)
with the existing per-batch SHAKE256 input. In both directions expect
SHA-256 `d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e`
for 40,961 bytes and
`1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f`
for 1,000,000,000 bytes. Check the regenerated source before READY.
The receiving application must use the length and digest from IXO3
without assuming a file pattern.

## Run order and precomputed IXB2 totals

Use Go at node 1, Python at node 2 and twelve Go transit processes.
Count one frame per directed edge, including the final ingress into
the stopped process. Exclude BCP and capture headers in this table.

| Source | Object bytes | Hold at node 7 | Bulk frames | Ethernet bytes |
| ---: | ---: | --- | ---: | ---: |
| 1 | 40,961 | prefix7 | 318 | 397,395 |
| 2 | 40,961 | prefix7 | 319 | 398,813 |
| 1 | 40,961 | final | 277 | 325,312 |
| 2 | 40,961 | final | 276 | 325,142 |
| 1 | 1,000,000,000 | prefix7 | 6,152,401 | 7,849,098,122 |
| 2 | 1,000,000,000 | prefix7 | 6,152,402 | 7,849,099,540 |

Require all four short cases to pass replay before starting either
large case. Stop at the first discrepancy. Retain the completed cases,
the partial output and the reason. Document a correction before a
new attempt. Record the actual build revision, hashes and limits.

In prefix7, hold the eighth DATA chunk of the batch starting at
20,480 or 499,998,720 bytes. Confirm termination of just the node 7
bulk process by signal 9 while the frame is held. Require the receiver
to compare the 8,960 retained bytes before appending. In final, stop
the same process while holding the digest ACK. Compare the last byte
again. Neither endpoint gets the fault schedule or a timeout command.
Keep the links up and stop renewing the primary after termination.
The sender must choose the alternate on its own using the
[exclusive timing limits](../stream-003/README.md#sender-deadline-clarification).
Require periodic renewed authorization of the alternate on long runs.
No transaction or policy change is part of this test.

## Verification and limits

Keep the full control capture, every short bulk ingress and the four
large sample batch starts 0, 499,988,480, 499,998,720 and 999,997,440.
Recheck every retained hop, authorization, file range, sequence and ACK.
Verify all 104 Linux interface deltas for the combined traffic, no
drops, matching per-direction hashes and lengths, and link removal.
Require sender, final ACK, receiver and driver post-exit readback
to agree on the file digest. Require five or 97,657 acknowledged
batches, one switch, no reissued write over retained bytes and a
successful alternate ACK before the original recovery deadline.

The large samples cannot establish the contents of every intervening
frame. The control process owns all identities and provisions the
bulk endpoints. This is a local data-path trial. It does not measure
independent control planes, physical links, live registry withdrawal
or an independent implementation. It cannot satisfy IPvX 1.0 alone.

## Preflight clarification

Before any transfer, separate two checks performed after the endpoints
exit. The unprivileged driver reopens and hashes the complete file.
The supervisor checks its length after the driver exits. While waiting
for the first grants, allow the Python receiver 12 seconds to cover the
driver's 10-second READY wait during sender hashing. All transfer,
renewal and recovery deadlines stay unchanged. Reject unplanned large
final-ACK cases before creating the lab.
