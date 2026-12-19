# ROUTE-008 · Restoring agreement after a lost final handshake frame

## Evidence and question

A replacement can send a signed CONFIRM and install a new session
locally while the surviving neighbour keeps the old session. The next
ROUTE then fails. [Diagnostics on ROUTE-007](baseline/README.md)
at `80b9f6b387ad9a7e361e2b4e89cbb4f0f786b4a0` reproduced the mismatch
in both directions. Repeating the exact bytes once rescued one lost
copy under a fixed schedule. Losing both copies still interrupted two
cases. Timing depended on the next ROUTE in **either** direction.
The original unsuccessful timing sweep and the correction to the number
of deliveries before a stop are included with the [source](baseline/).
A direct signed ROUTE on the new session worked in all 19 replacement
sessions when it was delivered. These are exploratory in-memory results.

Can one endpoint use positive evidence from its neighbour before
relying on a new session for forwarding? Can it recover when that
evidence also disappears? This is a proposed local policy for a
specific test profile. The BCP 0.2 wire encoding and Core stay fixed.

## Procedure fixed before Ethernet trials

Retain the [ROUTE-007 procedure](../route-007/README.md#procedure-fixed-before-ethernet-trials)
including the five-second local route retention, 42 staggered routing
processes, 52 links, original 52 sessions by 8.8 s, four requests per
endpoint, six announcement waves and the same resource and isolation
limits. Use a new Linux ARM64 container for each trial, no external
network, host mounts, wallets or transactions. Keep the 27 s clock,
90 s outer bound, 4 CPUs, 2560 MiB memory, 192 tasks and 96 MiB of
temporary storage. The supervisor provides a local ingress fault
descriptor only to the receiving test fixture. It never schedules a
route, a retry or the release of a session.

1. Initial discovery is unchanged. At 13.6 s stop the selected child
   processes. As in ROUTE-007 restart each using its saved checkpoint
   after a local 6.5 s wait. Open every missing port at age 400 ms
   before processing queued frames. Preserve the existing tie-break
   for crossed HELLOs. A restarted router that answers a preferred
   HELLO leaves retries for this exchange to the initiator.
2. On sending a replacement CONFIRM the restarting initiator installs
   the session in Core and marks that exact peer and session provisional
   for export. The responder that accepts a replacement CONFIRM
   immediately returns a signed ROUTE on that link. It advertises just
   itself with sequence 1, fresh nonce and two-second lifetime. This
   consumes one control frame and a route cache entry. Normal
   advertisements here last 30 seconds. Treat the short direct
   announcement as local to the link and never relay it.
3. Only a ROUTE admitted by Core on that peer's current session can
   release its provisional state. A normal advertisement counts as
   well. While any port is missing or provisional, hold ordinary
   authenticated suffixes without onward transmission or later reuse.
   Reject any stale arrival without forwarding and check the old
   binding separately in replay. DATA is scheduled outside this
   handshake window. No inference about in-flight DATA follows.
4. Retry at local age 3.6 s if evidence is missing. Require a new HELLO
   nonce, transcript and session. A new successful exchange retires
   previous session state and sequence floors. Retain the old-session
   negative controls on each affected direction. The final session on
   every affected link must agree at the two ends.
5. The fixture records all physical receipts and then deliberately
   omits the indicated input before BCP processes it. Require a signed
   `loss` event tied to the exact received frame. The tap must see
   the frame. Link and kernel drop counters must stay at zero. This
   tests missing protocol input on real local Ethernet, without
   attributing loss to the physical network.

| Case in order | Restart | First omitted ingress after restart | Required recovery on the 7–13 link |
| --- | --- | --- | --- |
| single | 7 | CONFIRM from 7 to 13 | old ROUTE rejected, 7 retries |
| passive | 13 | CONFIRM from 13 to 7 | old ROUTE rejected, 13 retries |
| cross | 7, 13 | CONFIRM from 7 to 13 | crossed HELLOs, one retry from 7 |
| answer | 13 | short ROUTE from 7 to 13 | ordinary ROUTE releases the session, no retry |
| both | 7 | short ROUTE and next ordinary ROUTE from 13 to 7 | 7 retries, replacing even the mutually installed session |

Require all first replacement handshakes through CONFIRM transmission
and any direct return transmissions by 20.95 s. Require release by
20.95 s on unaffected replacement ports, by 22 s on the target link
in `answer`, and by 23.95 s on the four retries. Measure recovery from
each second boot to the last incident **initiator reception** of valid
return evidence, including both endpoints of a restarted pair. Check
both route directions. Require local refusal on the first attempt,
12 paths costing 7 at the second and last, and 11 costing 8 during
the outage. Require six completed 208-byte exchanges over seven hops
per trial, with receipts by 750 ms from each scheduled attempt.
Preserve all first attempts. Stop on any discrepancy and record a
revised procedure before another run. Reader repairs use the original
records. Replay the public evidence with Python and Go.

One operator and kernel provide a synthetic registry, link layout,
clock and restart schedule. This experiment does not establish a
general timeout bound, independent implementation, acceptance of a
standard or recovery from a host failure.
