# STREAM-021 · Each node renews its own path

## Question

Can the [STREAM-020](../stream-020/plan.md) transfers finish when no
central process opens a path or issues a renewal? Combine the
[ROUTE-005](../route-005/README.md) per-node speakers with the unchanged
STREAM-020 Go and Python bulk workers. Preserve both protocols and
all twelve bulk predictions. The initial roster, access policy, times,
export rules, fixed topology and test identities remain public fixtures.
This does not test cold boot, independent operators or a live registry.

## Setup

One disposable local ARM64 Linux container per trial. Use the same
image, read-only root, two temporary filesystems, four CPUs, 2,560 MiB
and 192-task ceiling as STREAM-020. No external network or host mounts.
Retain the same 52 private pairs without IP addresses, no IP routes,
MTU 1500 and zero loopback traffic. Give the supervisor only NET_ADMIN
and NET_RAW in the container. Each participant drops both before using
its inherited sockets and starting a bulk process. Keep a passive
receive tap at each of the 104 control ports, plus Linux packet counts
and drops for each of the 28 bulk ports. Limit the container command to
220 seconds and the experiment through final readback to less than
178 seconds on the shared elapsed clock. Stop and retain partial
evidence at the first discrepancy. Record any revision before retry.

Start 42 BCP processes, each with its own journal, keys from the
ROUTE-003 public fixture and only that node's ports. The supervisor
can supply static inputs, collect observations and stop the trial.
It cannot issue a route, path grant, switch command or content key.
Use a shared monotonic origin. Reuse the local HELLO schedule from
ROUTE-005 with sessions expiring at second 200. At second 4 both
endpoints export the first wave. Expect 52 handshakes and 136 signed
announcements. At 5.1 seconds the source chooses its preferred path and
then a disjoint path for the same object. Use two IXO3 requests with
fresh keys, their two distinct receipts and the STREAM-007 commitment.
Require seven links in each direction per path, 28 opening frames and
320 BCP frames through the end of startup. A relay learns its context
from the authenticated request and sees the matching return before
starting its own bulk process. Endpoints check the pair before use.

## Local renewal

Starting at 6.4 seconds, each endpoint originates signed advertisements
on the two paths every 1.5 seconds. Use a one-second maximum processing
window from the scheduled start of a round. Each relay admits the
advertisement locally and extends it towards the other endpoint. Issue
a local grant only with both directions for that path in the same round,
after checking the authorized connection, edges and sizes. An endpoint's
own advertisement counts for one direction. Require the exact signed
opposite route. A grant runs until the scheduled start plus 4.5 seconds.
It may not revive a lapsed grant. Only a speaker's own child receives
the grant. Keep request and receipt paths distinct.

Allow the sender to hash the object before use. Start its first group
on round 3 (10.9 seconds). Start other bulk workers on round 0.
The two isolated endpoints choose the alternate on the same local
timeout rules as STREAM-020. Only node 7 receives the failure mode.
After draining the interrupted group it terminates its own held bulk
worker by SIGKILL and ceases extending advertisements across the gap.
Its BCP process remains to log inbound traffic. It cannot grant the
primary again. A wave already in flight may finish on one or both
sides. Never grant the primary from a round begun after termination.

For each complete round expect 14 control frames on the alternate.
On the primary expect 14 while forwarding, seven for a full round
after termination, or a partial wave during the transition. Verify
the exact forwarded prefixes from observations. Stop all nodes in the
quiet interval after a round, only after both endpoints finish. Require
at least one full post-stop round in every interrupted transfer.
In large trials require active use of the alternate after the last
primary grant has expired. Require multiple local renewals during
each large transfer.

## Order and evidence

Run the exact [trial matrix and bulk counts](../stream-020/plan.md#order-and-checks).
For 706,561 bytes run control, prefix7 and ackgroup, sender 1 then 2
for each. Replay all six before repeating that order for 1,000,000,000
bytes. Verify the complete file through independent readback at run
time. Retain all short ingress, the same six batch offsets per large
object, complete BCP traffic, per-node events, application records and
link counters. Check that tap bytes agree with both speakers in link
order. Reconstruct the startup, path selection, signed renewals,
local deadlines, loss and all bulk counts from the records. Test
inconsistent evidence offline. The shared clock, public keys, local
process reports and measurement authority do not establish trust
between sites. No release decision follows from this test.
