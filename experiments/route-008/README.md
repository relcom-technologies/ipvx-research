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

## First Ethernet measurements

The [procedure](profile8.py) was committed at
`6697ee2c667250f8dce9bd21841ff4de21f3d513`, the [router](node8.py)
and [runner](capture.sh) at
`3b22943ce773b4233fb7852030371a172df93702`. All five runs used
the [same ARM64 image as ROUTE-007](../route-007/README.md#first-ethernet-measurements)
with ID `sha256:b886f727e7d0aa16cf65eae5f3b7726e2fbd32172928ba1cf21e9ce74b1e8ced`.
Each run started once. Times exclude process creation and the prescribed
6.5 s wait. Recovery includes the initial 400 ms pause and ends at the
initiator's receipt of the final session's first usable return. For two
restarted neighbours the table gives both local elapsed times in node
order. Round trips begin at route choice and end at receipt delivery.

| Case | Frames | Sessions admitted | Missing inputs | Direct replies sent | Ordinary replies used | Held | Stale rejects | Recovery, ms | Longest round trip, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| [single](evidence/single/report.json) | 1089 | 54 | 1 | 2 | 0 | 1 | 1 | 3614.663 | 33.619 |
| [passive](evidence/passive/report.json) | 1089 | 54 | 1 | 2 | 0 | 1 | 1 | 3615.615 | 36.822 |
| [cross](evidence/cross/report.json) | 1091 | 55 | 1 | 3 | 0 | 2 | 0 | 3611.030, 3611.046 | 31.375 |
| [answer](evidence/answer/report.json) | 1093 | 54 | 1 | 2 | 1 | 0 | 0 | 905.353 | 34.000 |
| [both](evidence/both/report.json) | 1090 | 55 | 2 | 3 | 0 | 1 | 0 | 3608.718 | 35.025 |

The [Python audit](audit8.py) and [Go reader](../interop-001/goreceiver/route_eight_test.go)
agreed on all six recovery times. The 5,452 frames contained 275
CONFIRMs, 272 of which reached the receiver protocol. Of the 272,
260 belonged to initial setup, one to an intermediate session in
`both`, and 11 to the final sessions on replaced links. Each accepted
replacement CONFIRM elicited a 398-byte direct ROUTE, for 4,776 extra
Ethernet bytes excluding FCS. In `answer` the first ordinary arrival
both released the session and forwarded a legitimate suffix. In
`both` each neighbour had already installed the same session but the
initiator had no evidence. One fresh handshake replaced it.

[Public replay](eight_protocol.py) checked each omitted input on a
detached copy of the pre-loss receiver. Every omitted input would
have been admitted there. Both live stale announcements were rejected.
Offline controls on all 22 replaced directions accepted a previous
announcement under the original session and rejected it under the final
one. The fifth wave never exported a held suffix. All 30 exchanges
completed and all ten early attempts were refused locally. The two
endpoints independently selected the permitted alternate during
each outage and returned to their original best route in the final
wave. The signed endpoint reports bind the received digests. The
public captures alone cannot prove decryption.

### Limitations found while checking

The first Python reader assumed that the preferred side of a crossed
HELLO sent only one probe. It stopped on the retained `cross` record
at the second probe. In the model the same reader also counted input
during downtime against the fault budget. It now distinguishes first
probes from retries and counts omissions only after the receiving
process is active. The first three records were checked again before
the remaining two trials. The initial Go reader in the model also
required a separate event between opening the session and forwarding
the first ordinary arrival. It now accepts the same validated arrival
for both purposes.

In [twelve synthetic timing checks](test_deadlines.py), a startup delay
of 249,100 µs at a retrying initiator put its direct reply exactly at
23.95 s. One more microsecond failed the deadline in four configurations.
In a separate [double CONFIRM loss test](test_eight_nodes.py) the first
expectation was that the final process would still lack a session.
Instead the third CONFIRM went out at 26.9007 s. It restored agreement
after the last DATA attempt and well beyond the declared bound. At that
attempt 11 routes were usable and the selected cost remained 8.

## Reproduce offline

Use the repository root with the BCP dependencies installed. No network,
container or registry access is required.

```sh
set -eu
lab=experiments/route-008
python3 -B -m unittest discover -s "$lab" -v
for mode in single passive cross answer both; do
  python3 -I -B "$lab/audit8.py" "$lab/evidence/$mode" "$mode"
done
(cd experiments/interop-001/goreceiver && go test -tags stacklab -count=1 -run '^TestEthernetRoute(Five|Six|Seven|Eight)$' -v .)
out=$(mktemp -d)
python3 -I -B "$lab/handoff.py" "$out/material"
```

Give only `exercise.zip` (SHA-256
`a4b817d5a18e186ca960fa4f9e0bc766845ee1a12ce6509ed09d8ea39911dc22`) to a new implementer.
The [English and Russian exercise](exercise.md) asks for 40 route
predictions and five summaries from public state, control frames,
their timing and the hashes of frames omitted at ingress. This
distinction is necessary because both the accepted and omitted
frames appear on Ethernet. The task omits the private credentials,
endpoint reports, DATA, receipts and observed answers. Keep
[review materials](review.md) separate until the first response
has been recorded.

A fresh assistant context received only the extracted exercise. Its
[reader](participant.py) produced a [first submission](first.json)
matching all 45 rows. It verified the inventory, handshake pairings,
local session state, route ages, permissions and costs. It did not
verify signatures. This is a same-team check of whether the exercise
can be solved from its public inputs. A separate operator and a live
implementation are still required.

```sh
unzip -q "$out/material/exercise.zip" -d "$out/exercise"
unzip -q "$out/material/review.zip" -d "$out/review"
cp "$lab/participant.py" "$out/"
python3 -I -S -B "$out/participant.py"
cmp "$out/answer.json" "$lab/first.json"
python3 -I -S -B "$out/review/compare.py" "$out/answer.json"
```

### Repeat on isolated local Ethernet

Build the image using the [ROUTE-003 procedure](../route-003/README.md)
and retain its full local ID in `image`. A build may require package
repositories. Preserve partial records. Expect fresh identities,
session IDs and times on subsequent trials.

```sh
set -eu
lab=experiments/route-008
out=$(mktemp -d)
for mode in single passive cross answer both; do
  bash "$lab/capture.sh" "$image" "$out" "$mode"
  python3 -I -S -B experiments/route-005/unpack.py "$out/$mode.tar" "$out/$mode"
  python3 -I -B "$lab/audit8.py" "$out/$mode" "$mode"
done
```

This fixture uses a short single-node announcement as local evidence.
A general protocol must distinguish it from a legitimate direct route
of the same lifetime. Cache pressure, simultaneous state updates,
delayed or reordered replies, loss during DATA forwarding and the
effect on unrelated ports need separate trials. The topology, clock,
process supervisors and code remain under one administration.
