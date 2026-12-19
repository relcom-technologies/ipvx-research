# STREAM-005 · Missing a signed change while holding traffic

## Procedure fixed before measurements

Can the destination carry a signed policy change back to a relay
that missed it? If both copies fail, can the relay discard its queue
on its own, without a controller releasing it, a link outage or expiry
of the 4.5 second route grant? Use the experimental wire formats of
[STREAM-004](../stream-004/README.md) unchanged. This tests a local
rule for a deliberately held batch. It cannot revoke unseen packets
already in flight or establish how fast a public registry finalizes.

Use the same 42-node, 52-veth-pair Linux ARM64 lab, 52 BCP 0.2
sessions, two seven-hop paths, 14 workers, public registry fixture,
Go at node 1 and the relays, Python at node 2, one clock and one
operator. The controller schedules other workers over inherited pipes.
Only the source gets the signed revision from the issuer. Network
copies travel exclusively on private Ethernet. Never use live keys,
host mounts, public interfaces, chain access or external traffic.
Use one disposable read-only container per trial with at most 4 CPUs,
512 MiB memory, 192 tasks, 96 MiB of temporary filesystems and
75 seconds. Drop worker capabilities and remove interfaces on exit.

1. In [matrix order](sequence.py) vary source 1 then 2, active lane
   0 then 1, queue DATA then ACK, issue keep, data withdrawal then
   ACK withdrawal, and for each variant omit one then both copies.
   Use fresh sessions, contexts and signatures in all 48 trials.
   Require both directions of both routes admitted initially. Use
   a single refresh for each lane and the earlier grant deadline.
2. Transfer the first 10,240 bytes on lane 0 and the next 10,240
   on the selected lane. Have relay 7 or 27 queue all eight frames
   of the third batch or its authenticated return ACK. Record the
   local queue time. For this queue require a valid successor to
   the opening policy before forwarding anything. Start a **250 ms**
   local deadline and listen on the relay's own ports. After reporting
   that the queue exists the relay must decide before reading another
   controller command. A probe or a request for the result cannot
   authorize transmission. Use the same relay behavior in all cases.
3. Issue a signed update as in STREAM-004. On the active lane the
   predecessor of the holder receives, verifies and installs the
   change, then suppresses its outgoing copy. This is a deliberate
   omission by a worker. Expect zero kernel drops. Send the same
   update along the other lane. The destination installs it and
   immediately echoes the exact signed bytes toward the source on the
   active lane. Authenticate every hop with its own directed MAC.
   In two-loss trials the neighbor on the destination side installs
   this return copy and suppresses forwarding to the holder.
4. With one omission, require all 14 workers to install the change.
   The holder passes the notice back to the original suppressor, which
   authenticates the duplicate and stops propagation. Require the
   holder to release or explicitly refuse the queue **before** its
   local deadline. Count 14 notice frames, including that duplicate.
   Under keep, require the entire 40,961-byte object, verified final
   digest ACK and independent file read. Under either withdrawal
   require refusal, with no subsequent bulk traffic.
5. With two omissions require exactly 12 notice frames, 13 installations
   and no notice on either inbound link of the holder. At or after its
   local deadline require an explicit expiry decision on revision 1,
   discarding the queue even under keep. No further bulk frames may
   appear. Distinguish timeout from knowledge of a withdrawal.
6. Recheck old signed state on all workers. Under either withdrawal
   challenge the source to send on each path and require two refusals.
   In every stopped transfer require 20,480 confirmed bytes, exactly
   20,480 bytes on disk with DATA held or 30,720 with ACK held,
   and no completion digest. Require the decision and all challenges
   within **500 ms** of starting local issuance, with all actions
   before the earlier route deadline. Reconstruct the full wire order,
   including the return notice before a released ACK, and compare the
   two endpoint logs, link counts and digests, ingress frames, Linux
   counters, clocks and file contents.

Stop on the first discrepancy. Retain the failure and commit an amended
procedure before any repeat. The outcome applies to this selected
queue and this schedule. Other workers are scheduled, the holder has
an explicit requirement to refresh, the two copy omissions are
injected, and all privileges and keys are managed by one operator.
There is no claim of general packet loss tolerance or cross-site timing.
