# STREAM-020 · Groups in flight on separate Ethernet workers

## Question

Can the two [STREAM-007](../stream-007/plan.md) endpoints send up to
32 batches before reading acknowledgements, then finish a file when a
relay process dies? The [single-process model](../stream-019/plan.md)
left open whether packets can actually be queued, whether one endpoint
can recover a whole unacknowledged group and what a real timer does.
Preserve IXO3, IXB2, the preselected paths and the per-batch ACK.
Use real elapsed time. No delay or bandwidth is injected.

## Fixed conditions

One disposable local Linux arm64 container per attempt. Use the
[ROUTE-003](../route-003/README.md) image procedure, pinned dependencies,
no external network, no host mounts, no new privileges, a read-only
root, 4 CPUs, 2,560 MiB memory, 192 tasks and temporary filesystems
of 1,380 MiB for data and 16 MiB for the worker. Use only NET_ADMIN and
NET_RAW for the supervisor to create 52 private veth pairs and prebind
sockets. Require unaddressed links at MTU 1500, no IP routes and zero
loopback traffic. Drop capabilities before protocol work. Clean up
the links and container. Limit the container command to 220 seconds,
the driver to 178 seconds, each grant to 4.5 seconds, the original
grant lifetime to 190 seconds and sessions to 200 seconds. Renew both
paths with fresh signed announcements every 1.5 seconds plus processing
until a relay stops, then renew only the alternate. Report the actual
socket buffers after requesting 2 MiB per inbound bulk socket. Check
the Linux packet socket drop counter separately from link drops.

Use node 1 (Go), node 2 (Python), twelve separate Go forwarding
processes and one test controller running 42 BCP identities. Establish
52 neighbour sessions, select two paths with six distinct relays each
and verify their IXO3 openings and receipts using the established
Ethernet control plane. Only the sender gets the seed. Neither
endpoint gets a fault instruction. Use the [STREAM-007 source](../stream-007/replay.md)
with seed 00 through 0f. Confirm the full SHA-256 at the source, after
reopening at the recipient, in the final ACK and on a separate read
by the driver.

| Bytes | SHA-256 |
| ---: | --- |
| 706,561 | `92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a` |
| 1,000,000,000 | `1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f` |

## Delivery and loss

Each group contains up to 32 ordered batches of up to eight 1,280-byte
chunks, or the remaining tail. Space the start of each successive
16-chunk burst within a group by a target of 500 microseconds from
the original schedule. Do not accumulate missed waits. Send every
chunk in the group before reading its first ACK. Require the exact
ordered authenticated ACK for each batch, with the file digest only
at the end. Use strictly less than 1 second from group start for
all ordinary replies and 5 seconds for the group ending the file.

Only a complete absence of replies to a nonfinal primary group
permits one switch. At timeout retry the entire unacknowledged group
on the already admitted second path using fresh sequence counters.
Check all replies before 2 seconds from the **original** group start.
Retain the original object offsets. The receiver can go back to the
start of the partial group or the preceding group at a boundary.
Compare every previously written byte. Acknowledge the replay cursor
even when the file already extends beyond it. Do not append repeats.
No partial ACK recovery or final ACK loss is part of this exercise.

Use the group containing the middle byte. Its first offset is 327,680
or 499,712,000. Only the process at node 7 receives the test condition.

- `control` forwards everything. Require no switch and no alternate DATA.
- `prefix7` forwards seven chunks of the affected group, holds the eighth
  and consumes the remaining 248 without forwarding. Expect a repeated
  prefix of 8,960 bytes on the alternate.
- `ackgroup` forwards the full group. Hold its first reverse ACK and
  consume the other 31 without forwarding. Expect a repeated prefix
  of 327,680 bytes, including 32 new per-batch replies.

After draining the affected direction the relay records its counters
and waits. Require the supervisor to confirm SIGKILL of its own child
before the sender's independent timeout. Keep all links up. A policy
withdrawal is a different experiment. No chain write, extension of
a deadline by a peer or new opening is permitted here.

## Order and checks

Run in table order, with source 1 then 2 for each row. Stop on the
first discrepancy. Keep partial results and record a revised procedure
before retrying. Pass offline replay of all short trials before any
large trial. The precomputed totals count one ingress per directed
link, including inputs consumed by the stopped worker. Exclude BCP.

| Bytes | Case | Frames from 1 | Octets from 1 | Frames from 2 | Octets from 2 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 706,561 | control | 4,361 | 5,547,969 | 4,361 | 5,547,969 |
| 706,561 | prefix7 | 5,157 | 6,676,697 | 5,406 | 7,029,779 |
| 706,561 | ackgroup | 6,281 | 8,106,689 | 6,249 | 8,102,273 |
| 1,000,000,000 | control | 6,152,349 | 7,849,024,386 | 6,152,349 | 7,849,024,386 |
| 1,000,000,000 | prefix7 | 6,153,145 | 7,850,153,114 | 6,153,394 | 7,850,506,196 |
| 1,000,000,000 | ackgroup | 6,154,269 | 7,851,583,106 | 6,154,237 | 7,851,578,690 |

Keep every control frame and every short ingress. For the larger
object keep each batch whose absolute start is zero, one batch
before the cut, the cut, 31 or 32 batches later or the final batch.
Compare per-link sent and received frame counts, lengths and running
digests. Include the control traffic in the interface counters.
Verify the route, grants, each sampled frame's contents and direction,
the order within each directed stream and causal order across links.
Record separately for each group the path, offsets, start, end of DATA
submission and acceptance of the first and last replies. Check that the
sender consumed no ACK before sending the whole group. Large samples
cannot reconstruct all payload bytes or authenticate the machines.

One administrator, one kernel, a synthetic registry, public fixture
identities and a shared control driver are explicit limitations.
Do not infer independent operators, live registry finality, path
performance between sites, congestion control or release acceptance.
