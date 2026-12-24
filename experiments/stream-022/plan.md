# STREAM-022 · Losing both processes of a router

## Question

Can both directions finish a billion-byte Ethernet transfer after the
loss of an entire logical transit participant, with no withdrawal or
switch message? In [STREAM-021](../stream-021/README.md) the forwarding
process stopped, but its local BCP process stayed up to receive and
record new advertisements. Here neither process can participate after
the cut. The alternate must stay authorized through independent local
renewals and carry new data beyond the last primary deadline.

## Before capture

Use the [STREAM-021 setup, isolation and timing](../stream-021/plan.md)
at revision `e4ccf01585b88c644ec1b79277991ac7b84ac3f2`. Preserve the 42
local speakers, 52 unnumbered virtual Ethernet pairs, 14 bulk workers,
separate journals, synthetic rights, fixed discovery, IXO3 openings and
signed refresh protocol including its nonce domain. No external
network, host mounts or real keys. One disposable local ARM64 container
per trial, 4 CPUs, 2,560 MiB, 192 tasks, 220 seconds at the command and
under 178 seconds on the experiment clock. Use the same bulk binary,
limits, group sizes, one-second timeout, expected bytes, crossings and
samples as [STREAM-020](../stream-020/plan.md#order-and-checks).
Check the image and worker before opening a destination.

Run controls, then prefix7, then ackgroup, sender 1 then 2 per mode.
Run the six 706,561-byte cases and replay each before moving on to the
six 1,000,000,000-byte cases in that order. Stop at the first discrepancy
and preserve any partial result. Record revisions before retry.

## Process loss and records

Isolate node 7 in a process group consisting only of the new BCP child
and its forwarding child. Register the lab supervisor as Linux child
subreaper so it can observe each exit. Controls keep both processes
through the normal shutdown and record a null outage.

In a fault, only node 7 receives the fault mode. Its worker uses the
same hold after seven forwarded chunks or loss of all 32 replies as in
STREAM-021. It saves the partial bulk record and stays alive. Its BCP
process records the hold, saves its signed prefix and waits for the
supervisor on a local pipe. No network announcement, route withdrawal
or stop command is sent to any peer. After checking both PIDs and
group membership, the supervisor sends **one SIGKILL** to this private
pair. Require both waits to confirm SIGKILL before the original group
times out. Record signal and observation times separately. The second
wait defines the conservative end of the outage injection. These are
observation bounds, not exact kernel death times.

The process that disappears cannot sign a shutdown event. Require the
actual signed prefix ending at the hold. Require every control
transmission on the passive tap in per-link order. Only the suffix of
each link into node 7 from the transition round onward can have no
matching application receipt. Never infer that an unpaired tap frame
was read. Require two such frames per full round after both exits,
one from each side. Check their signed contents offline. Require seven
primary and fourteen alternate transmissions in each such round, no
new primary grants from those rounds, and at least one full round of
observation. A wave spanning the cut may be partial.

## Checks and boundaries

Verify full digests on the receiver, at the sender through its final
receipt and on reopening the file. Check the original [control and
bulk invariants](../stream-021/replay.md), link and socket counters,
and zero loopback traffic. Keep all short ingress records and the
same large samples. Replay all twelve archives offline. Test rejection
of inconsistent PID, exit, timing, event, tap and grant evidence. Record
bytes from complete alternate attempts beginning after all primary
grants expire separately from the first retry.

The supervisor injects a controlled fault after a known group drains.
The host, interfaces, common clock and both adjacent systems survive.
This cannot demonstrate physical power loss, router replacement, new
path discovery, independent implementations, a live registry, or
acceptance under the [IPvX roadmap](../../docs/ipvx-roadmap.md).
