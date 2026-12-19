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

## Stop and amendment before resumption

The [initial run](https://github.com/relcom-technologies/ipvx-research/tree/e1097dad74067c0fa44271d7b06988e69a183711/experiments/stream-005)
produced both `a-0-data-keep` cases. The original checker failed to
advance its preceding-command timestamp. Its per-command deadline
checks still applied, but the inter-command order check was incomplete
and the reported remaining grant used the second refresh's end.
Retain the [first](stopped/prior-one.json) and
[second](stopped/prior-both.json) superseded summaries. Replay every
command sequentially before accepting either capture. With the last
command finish as reference, 4,405,771 and 4,193,016 microseconds
remained. No other metric changed. Do not rerun these two cases.

The running series stopped independently at `a-0-data-data-one` before
the first worker grant. The [control ledger](stopped/control.json) and
[348 frames](stopped/control.pcap) show two refreshes from 2,565,858
to 3,075,479 microseconds. The span of 509,621 microseconds exceeded
the strict 500,000 microsecond setup window. The
[partial record](stopped/run.json) contains the initial projection.
No queue or revocation measurement exists for that attempt. The
failure archive used the name `transfer.pcap` before the supervisor's
normal rename. Preserve those same bytes as `control.pcap` for replay.
The cause of the scheduling delay is unknown.

After committing the correction, resume in a new private directory
at the stopped case with fresh sessions. Retain the same worker,
setup limit, queue cutoff, challenge bound and ordering. Allow the
host to settle between trials. Check each trace before advancing,
stop on any further discrepancy and preserve all partial records.

### Image availability before the next launch

The first two cases and stopped setup used local ARM64 image
`sha256:3f60d73a717ae9080c97c8c2232867d523ef1c48eee109831f17d5c76f4dd5e0`.
Before the next launch Docker reported that ID missing. It returned
125 with zero archive bytes and created no trial. An offline build
lacked cached packages. Rebuild with the same pinned
[base and recipe](../stack-002/ethernet.Dockerfile) and
[dependency lock](../../bcp/requirements.lock) using the normal
package sources in the build step only. The new image
`sha256:fdf42160aec1f72aa7fd2efcd57bffeba5fcb1576de14852b25a00fac0effc7c`
reported aarch64, Python 3.12.16 and cryptography 50.0.2.
Keep the original Go worker with SHA-256
`5612889e428d1dac7406e0fb5d3e4e227688cffce6405434228f42d90a4ec1cb`. Use a new directory, start at
`a-0-data-data-one` and keep all measurement limits, including no
external network. Compare decisions across the series and label
the image change when reporting timings.
