# BOOTSTRAP-015 · Can the receiver recover without a scheduled full update?

Status: local experimental procedure. No registry access, deployment,
release designation or network permission. Preserve BOOTSTRAP-014.
Only this new directory and its tests use the following profile.

## Hypothesis

A relay that has learned a signed withdrawal but cannot reconstruct the
new record should be able to recover on demand. A lost request and a
lost response require different wire accounting. Exhausting the request
budget must leave the relay closed to both directions. Neither the notice
nor the request grants access.

## Controls

Use the H1 through H3 setup and local time of BOOTSTRAP-014. Keep device
keys and name proofs unchanged within a deployment. Issue one withdrawal
while six local processes probe both directions over memory links. Reverse
the withdrawal direction and initial dispatch order in the second deployment.
Share only lab device configuration and signed history across alternatives.
Use fresh sessions and individual ledgers. The driver holds all roles.

| Mode | First record | Previous support available | Intervention |
| --- | --- | --- | --- |
| full | IXU2 | no | None |
| cached | IXD4 | yes | None |
| pull | IXD4 | no | None |
| request-loss | IXD4 | no | Withhold the first query before provider processing |
| reply-loss | IXD4 | no | Withhold the first complete answer after provider processing |
| silent | IXD4 | no | Provider unavailable for all requests |

Only the driver knows the intervention. The relay receives a cache choice,
two local control directions, a clock origin and its initial inputs. No
schedule, retry count from the driver, loss flag, expected policy or H3
answer is provisioned. Include a separate request pipe for each worker.
No full record follows a delta unless a request actually arrives.

## Trial bounds

Start local signing one second after the shared monotonic origin. Send
the first record immediately after assembly. Probe each direction once
per 100 ms pair for 38 pairs per path. Serialize paired DATA and control
events. Retain the original 4.4 s elapsed limit and require controls
before and after the withdrawal. A separate held H1 ticket is outside
the probe count. Count output at insertion into the local memory link.

On a cache miss first durably remember H3, reopen the ledger and confirm
that H2 remains installed with the higher target outstanding. Ask for
the exact checkpoint in a signed IXQ5. Send the first request immediately
when possible. Wait at least 250 ms from each send before retrying,
with at most three sends for this target. Recheck the target each time.
On receipt of the matching full update use ordinary full validation and
installation before resuming the reverse direction. Never install from
a request alone. The retry budget is local to this process lifetime.

Verify the query with a separate Go reader using the locally enrolled
relay public key, the expected link and the provider's checkpoint identity.
Process a request only above the last accepted attempt for this path.
Allow gaps. The provider holds its own verified update. It returns that
record only. One complete answer at most per accepted attempt. Assume
a direct, isolated link. This does not propose a public response service.

## Required observations

Require exactly 0, 0, 1, 2, 2 and 3 attempts respectively in the six
modes. This includes a scheduling assumption for the first successful
round trip, which must avoid an extra retry. Report any departure as a
failed trial. Both loss cases must sample at least one unavailable pair,
then recover. A prompt answer may precede the next probe. With no
answer, sample an unavailable pair after the final request and remain
unavailable through the end. On successful installations require
explicit policy denials and byte-checked reverse delivery. Do not
require that a missing sample or an elapsed timer indicates success.

Count all requests and emitted responses at the sender, including
withheld frames, separately from delivered control bytes. Exclude pipe
framing. Retain public signed history, requests, event ordering, control
frames, packet observations and hashes. Independently replay the query
signatures in Python, both directions of packet decisions and all
outcomes. Compare the Go checker with portable examples. Repeat the
trial with fresh keys and sessions. Stop on errors and preserve failures.
The public transcript cannot prove host clocks, a real loss, unlogged
traffic, private plaintext checks, physical delivery, operator
independence or external consensus latency.
