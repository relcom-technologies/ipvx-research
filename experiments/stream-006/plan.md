# STREAM-006 · Proposed file opening over BCP

## Question

Can a receiver learn the actual size and SHA-256 of an opaque object
through authenticated openings on two authorized paths, and can two
language implementations agree on when both paths are ready? The
[IXO2 experiment](../stream-002/README.md) fixes the object pattern.
Keep it and every prior vector unchanged. Use a separate, opt-in
experimental format, IXO3. No allocation, standard or deployment is implied.

## Before the first exchange

Run offline on the synthetic [ROUTE-003 network](../route-003/README.md)
with public identities. Use only in-memory links, private ephemeral
journals and temporary files. Do not retain ephemeral opening keys.
Use one fresh setup per direction, source 1 first. Retain the source
revision and aggregate results, including the first discrepancy. Stop
on failure and record a correction before another exchange.

For public test bytes take the specified number of bytes of SHAKE256
over the ASCII string `IPvX/STREAM-006/input`, a zero byte and a
single byte equal to the numeric source. This is a reproducible test
input only. It is not a pattern rule for the receiver.

| Source | Destination | Bytes | Expected SHA-256 |
| --- | --- | ---: | --- |
| 1 | 2 | 40,961 | `56f90bafac7545424fde4e4f8c1eedec7d87baeb4d68d4d247b650982768fc5a` |
| 2 | 1 | 10,241 | `df397f0e4999cffbb3c61b4a31cb4820e00b7864e599c037a7fb4f1250b68746` |

## Pass criteria

1. Establish 52 neighbour sessions and propagate both sets of routes
   using 292 BCP frames. Select two authorized, internally disjoint
   seven-hop paths. Require each receipt to traverse its exact reverse.
   Check the separate bulk size permissions for both directions.
2. Exchange two 128-byte OPEN plaintexts in BCP DATA, with distinct
   content keys and matching metadata. Require the phase-one receipt
   on lane zero and a phase-two receipt binding both immutable packet
   contexts on lane one. Count 28 more BCP frames, 320 in total per
   direction. No OPEN plaintext may be delivered to a transit node.
3. Verify the same pair and receipts with Python and Go. Require
   identical stream ID, length and digest. Reject inconsistent metadata,
   wrong receipt phases, swapped contexts, repeated keys, malformed
   lengths, the previous version and a completion for another pair.
   Exercise exact minimum and maximum object lengths in codec tests.
4. Initialize the opaque file receiver from verified metadata alone.
   Supply the test bytes locally in bounded chunks and verify the
   reopened file. Change the last byte in a separate check and require
   rejection before the final ACK. Keep the delivery of object bytes
   separate from the measured BCP exchanges.

This tests an opening and a local handoff. No bulk data crosses a
network, and no path is activated for live traffic. Grants, revocation,
failure recovery and simultaneous openings across implementations need
separate integration. All agents are on one team.
