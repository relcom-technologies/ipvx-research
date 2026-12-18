# STACK-006 · Autonomous Go and Python failover

Experimental local test of the [IPvX roadmap](../../docs/ipvx-roadmap.md).
Use the eight isolated virtual Ethernet pairs, per-process key generation
and signed enrollment of [STACK-005](../stack-005/README.md). A runs Go
and B runs Python. Swap the Go and Python roles between the two relays.
R has the cheaper path. S is the alternate. There are four data links
and four enrollment links. The issuer, host and administration are shared.
No network finality, external author or operator is assumed.

## Plan before measurement

Use one disconnected Linux ARM64 container per trial. Use a read-only
root, no host mounts, no external network, no new privileges, default
seccomp, one CPU, 384 MiB memory, 48 processes, 96 MiB of non-executable
temporary space. Only the fixture sets up veth pairs and bound packet
sockets. Each actor drops all effective capabilities before key creation.
Require no IP address or route on these links. Stop within 90 seconds
and limit autonomous traffic to 60 seconds. Stop a series on an error
and retain the reason before changing or repeating it.

1. Complete registration, four sessions and eight advertisements. Sign
   the source manifest. Close every command pipe after a single activation
   carrying the common Linux monotonic origin and object size. Only status
   flows back through the pipes. Each process reads its own clock, frames
   and carrier. The epoch is artificial. No clock steps are injected.
2. Transfer the byte pattern i modulo 251 using authenticated DATA and
   COMPLETED receipts with up to eight 128-byte chunks outstanding.
   Every 512 completed chunks within each half, drain the window and
   reannounce both endpoints over all remaining relays. The source sends
   its origins first. The destination waits for all extended paths, then
   advertises back. Resume when all return announcements arrive. Retain
   the five-second local route lease. Each round uses eight frames in
   the first half and four in the second.
3. Drain before chunk 33 of 65 or 3,907 of 7,813 (one-based). Allow one
   outstanding request at that boundary. Exit R after validating its
   receipt, before forwarding it. Either take down its two links or leave
   them up silently. Do not notify the endpoints. Require carrier loss
   detection within 500 ms of observing exit when applicable. Otherwise
   the sender excludes R on its one-second receipt timeout. The receiver
   excludes R on the authenticated duplicate from S. Check the same message
   and request hash, fresh packet identity, one duplicate, no additional
   application delivery and a receipt via S within two seconds of R's last
   decision, before any new signed state.
4. At 4,224 or 500,096 confirmed bytes the source pauses itself. Either
   withdraw the forward right immediately or issue an unchanged successor,
   verify both names again, discard old sessions and routes, and establish
   two fresh sessions and routes through S. Preserve the stream. Complete
   the transfer, compare signed endpoint digests and queue a final probe
   at S before withdrawal. Require POLICY_DENIED at S and
   NO_AUTHORIZED_ROUTE at the source. No further forwarding is allowed.
5. Check full data and issuer captures, signatures, per-link ordering,
   counters, zero drops and C decoder acceptance. Expect 155 data-link
   and 15 issuer frames on early withdrawal, 294 and 18 on short completion,
   31,370 and 18 on long completion. Require the long run to exceed the
   initial five-second lease and verify all fourteen reannouncement rounds.

Run all sixteen combinations of source, Go relay, carrier or silent loss,
and refresh or withdrawal at 8,193 bytes. At 1,000,000 bytes complete
both directions with Go as R under carrier loss and Go as S under
silent loss. Do not infer independence, link speed or a universal
convergence bound from these observations.
