# ROUTE-006 · Staggered starts and local router replacement

## Procedure fixed before measurements

Can the 42 [ROUTE-005](../route-005/README.md) participants discover
their neighbours when they start at different times? Can they recover
without a controller after a routing process loses all its sessions?
Test the BCP 0.2 wire profile unchanged. This is a local Ethernet
experiment with a supplied public registry. It cannot establish
independent operators, external finality or a standards decision.

Run the four cases once each, in order, with fresh identities. Use
separate disposable read-only Linux ARM64 containers, 4 CPUs, 2560 MiB
memory, 192 tasks, 96 MiB temporary storage and 90 seconds per case.
No host mounts, external network, credentials, wallets or transactions.
Keep the 52 private Ethernet pairs up without IP addresses or routes.
Observe carrier, interface and loopback counters and link removal.
The common test supervisor distributes the public roster, clock origin
and one local fault flag per wrapper once, then closes the pipes before
time zero. Its remaining work is observation, accounting and cleanup.
No further routing instructions or central process restarts.

Each of the 42 local wrappers drops capabilities before generating
fresh Ed25519 and X25519 keys. It owns only its assigned ports.
A local wrapper keeps its own identity, checkpoint journal on tmpfs
and prebound sockets across the death of its child. It discards and
accounts for ingress while the router is absent. Each new child starts
from a clean BCP core. It gets neither previous link sessions, pending
handshakes, sequence numbers nor cached paths. Retain the checkpoint
across a replacement and verify it before the new router starts.
The parent records the actual child exit status. The test trusts this
local account, the isolated container, clock, journal and worker code.
Loss of the whole machine, power failure and hostile hosts are outside
the observation. No private key leaves its local process family.

### Inputs and timing

Use the [public parameters](profile6.py), the same 52 links, roles,
directed edge prices, permission and 208-byte test messages as ROUTE-005.
All times below are seconds. Use a single host monotonic clock for
observation, with synthetic UTC second 2,000,000,000 at the origin.
Start each router at 0.1 plus 0.04 times the remainder of 37 times
its ID divided by 43, except endpoints 1 and 2 at 2.2 and 2.45.
Allow up to 0.25 seconds of scheduling delay. All protocol and
application timers below use the **actual local boot** as their origin.
Only the failure injector, initial delays and observation stop use
the common experiment clock.

1. For each adjacent pair let the higher configured degree initiate.
   Break a tie using the smaller numeric ID. At local age 0.1 and
   every 3.2 thereafter send a fresh HELLO on each such port still
   missing a session. An inactive port drops the frame. An active
   router applies the BCP limit of one incoming HELLO per second.
   Record every refusal. The only permitted protocol rejection during
   normal traffic is a rate-limited HELLO. Require at least one initial
   drop, one rate rejection and a successful retry for each failed
   port. Complete all 52 handshakes by 8.8. Each accepted session
   expires at synthetic second 2,000,000,200.
2. Each endpoint originates fresh advertisements on both ports at
   local ages 6.8, 9.8, 12.8, 15.8, 18.8 and 21.8. A relay extends a
   signed suffix only from its neighbour, as in ROUTE-005. Retain the
   30-second UTC lifetime and five-second local limit. Account for
   every expected export including those arriving at an absent router.
   No export beyond an absent router. Finish each direction of each
   wave within one second of its scheduled start.
3. At local ages 0.3, 8.2, 17.2 and 23.2 both endpoints independently
   choose a path for a distinct request. Require no path and no packet
   on the first attempt. On the second and last require twelve choices,
   cost 7 and the primary path. For the third use the table below.
   Complete each accepted request and receipt within 0.75 seconds of
   the scheduled DATA attempt. Require seven hops each way, a separate
   choice for the receipt, unchanged immutable fields, one new delivery
   and correct content. A refusal emits no packet.
4. For selected routers save the local observation segment at 13.6
   between waves and terminate the router process with SIGKILL. Require
   the wrapper to observe signal 9 by 13.9. After 6.5 seconds of local
   outage start a new router. Require four fresh sessions per replacement
   and all replacements connected by 20.95. Each affected node is an
   initiator on all its ports. No endpoint receives the case label.
5. Stop at 27.0. Require exact agreement between worker TX, peer RX,
   passive tap bytes and counters, zero kernel drops and zero loopback
   traffic. Check framing in C99. Verify the signed reports and public
   traffic offline in Python and Go. For every replaced direction,
   replay a prior signed advertisement in two disposable receivers at
   replacement time with fresh replay floors. Only the previous session
   should accept it. The new one must give `AUTH_FAILED`. No such
   probes enter the live links. Check no key reuse between cases.

| Case | Terminated routers | Third attempt from either endpoint |
| --- | --- | --- |
| steady | none | twelve candidates, cost 7 |
| left | 3 | six candidates, cost 14 |
| right | 22 | six candidates, cost 14 |
| split | 3 and 42 | no route and no packet |

This procedure tests initiator loss at a quiet boundary while the
network continues. Silent loss of a responder with its initiator
still holding a session, in-flight loss, asymmetric links and independent
clocks remain open. The deployment supplies peer IDs, link orientation,
degree and export policy. The routing protocol controls retry timing
and path selection within those constraints.

Stop on the first discrepancy. Preserve partial observations. Record
any revision to the procedure in the working branch before retrying.
Keep repairs to offline readers separate from repeated measurements.

## Observations on 19 December 2026

The procedure and parameters were recorded at
`1beda3f0d31462449a583ed47950aee95cf75a53`. The [router](node6.py),
[supervisor](supervisor6.py) and [launcher](capture.sh) were recorded at
`4ffd12a249aef72b969729f644dd35544e90ae1a`. All four first attempts
completed in their original order. Analysis and the independent-language
reader followed separately. The local image ID was
`sha256:fdf42160aec1f72aa7fd2efcd57bffeba5fcb1576de14852b25a00fac0effc7c`.
The image used Python 3.12.16 and cryptography 50.0.2 on Linux ARM64.

Each run had 42 local wrappers. They started routers on their own
delays. In each trial 33 HELLOs arrived before the intended receiving
router had started. Ten more arrived too soon after another HELLO at
an active receiver. The initiators sent 43 retries on their own
timers. The last initial CONFIRM arrived between 8.018600 and 8.031087
seconds after the lab origin. Endpoints first attempted DATA while
discovery was still in progress. Both refused locally in every case.

| Case | Last initial CONFIRM (s) | Sessions | ROUTE frames | ROUTE discarded during outage | Exchanges | Refusals | Ethernet frames |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [steady](evidence/steady/report.json) | 8.030799 | 52 | 816 | 0 | 6 | 2 | 1,099 |
| [left](evidence/left/report.json) | 8.018600 | 56 | 738 | 14 | 6 | 2 | 1,033 |
| [right](evidence/right/report.json) | 8.025773 | 56 | 738 | 14 | 6 | 2 | 1,033 |
| [split](evidence/split/report.json) | 8.031087 | 60 | 660 | 28 | 4 | 4 | 939 |

One failure left six usable paths. Each endpoint moved from cost 7 to
cost 14 for the third DATA and receipt. When the two branches lost a
router each, neither endpoint emitted DATA on its third attempt.
All final attempts returned to the least expensive primary path with
twelve candidates. No interface went down. The local wrappers recorded
the missed advertisements. The kernel reported zero drops and no
loopback traffic. The four captures contain 4,104 frames and 3,439,380
Ethernet bytes. All 22 completed requests carried 208 plaintext bytes
and returned a separate receipt. DATA choice to signed receipt event
ranged from 24.222 to 45.182 ms.

| Local report | Outage from observed death to boot (s) | New boot to fourth CONFIRM reception (ms) | Death to fourth CONFIRM reception (s) |
| --- | ---: | ---: | ---: |
| [left, 3](evidence/left/node-3.json) | 6.521785 | 118.465 | 6.640250 |
| [right, 22](evidence/right/node-22.json) | 6.507426 | 117.950 | 6.625376 |
| [split, 3](evidence/split/node-3.json) | 6.510169 | 109.806 | 6.619975 |
| [split, 42](evidence/split/node-42.json) | 6.510206 | 108.826 | 6.619032 |

Timing includes deliberate waits. The second interval includes the
100 ms delay before the first local HELLO. It ends on the last adjacent
receiver's CONFIRM observation. Fresh advertisements and the final
successful application exchange occur later. These timestamps cannot
establish an upper bound on failover of a running stream.

### Evidence and controls

For each case `bootstrap.json` contains 42 new pairs of public keys.
All 336 public keys across the four runs are distinct. The signed
`node-N.json` reports use the [ROUTE-005 encoding](../route-005/README.md#evidence-format-and-replay)
with domain `IPvX/ROUTE-006/report` followed by a zero byte, schema
`ROUTE-006/node/1` and the local flag `restart` in place of `quiet`.
The signing process is the node's local wrapper. Its child writes one
observation segment per generation. The parent records the actual wait
status and signs the combined record. No ingress is required during
the short interval between the initial child's halt and observed death.

| Additional event | Values after the event name |
| --- | --- |
| boot, halt, finish | zero-based local generation |
| down | termination signal observed by the parent |
| drop | neighbour and hash of the preceding RX while no router is listening |
| reject | neighbour, hash of the preceding RX and BCP rejection code |

The tap supplies the raw bytes in `frames.pcap`. The time is the signed
worker RX time, including local wrapper discards. Sort by RX time, node
and local event position. The [audit](audit6.py) verifies this join
and the 104 directional counters. The [Python replay](six_protocol.py)
checks BCP state, timing and application binding. A [Go reader](../interop-001/goreceiver/route_six_test.go)
checks public observations separately. C99 checks frame syntax. The
offline readers cannot decrypt payloads. The running endpoints checked
the actual plaintext and signed their observations through their local
wrappers.

At each of the 16 link replacements the offline replay tested the last
accepted incoming advertisement in both directions. All 32 originals
were admissible under the earlier session in a disposable receiver with
fresh sequence floors. At the same instant all 32 were rejected under
the replacement session. Both tests used identical signed bytes.
This control isolates the session change from the original replay
floor and UTC expiry. It grants no permission to reuse an old session.

## Reproduce offline

Use the repository root with the BCP dependencies installed. No live
network, Docker, credentials or blockchain are required for replay.

```sh
set -eu
lab=experiments/route-006
python3 -B -m unittest discover -s "$lab" -v
for mode in steady left right split; do
  python3 -I -B "$lab/audit6.py" "$lab/evidence/$mode" "$mode"
done
(cd experiments/interop-001/goreceiver && go test -tags stacklab -count=1 -run '^TestEthernetRoute(Five|Six)$' -v .)
out=$(mktemp -d)
python3 -I -B "$lab/handoff.py" "$out/material"
```

Give only `exercise.zip` to a new implementer. The [English and Russian
exercise](exercise.md) asks for four link summaries and 32 route decisions
using only the control traffic, active process windows, public registry
and decision instants. The [reviewer](review.md) keeps `review.zip`
separate. Files have fixed timestamps, explicit inputs and deterministic
ordering. Public keys, the live interval of each child and all control
frames are included. DATA, receipts, disposition logs and completed
answers are excluded. Sequence numbers can have gaps. Label signature
verification and policy processing separately from prediction. A match
cannot establish independent operation, an explicit refusal or plaintext
delivery.

A fresh assistant context received only the extracted exercise with
SHA-256 `e63d31273f3f2944d9fcbc2495ba91f4664ff991284e7be883b53d26653e0ff6`
for the archive. Its [first reader](participant.py) produced
[a first submission](first.json) matching all 36 rows. It checked the
public handshake material, timing, costs and policy without verifying
the cryptographic signatures. This is a same-team check on the supplied
materials. The reader is an offline sample for the fixed verified records.
Run only on this trusted exercise, with Python assertions enabled.

```sh
mkdir "$out/exercise"
unzip -q "$out/material/exercise.zip" -d "$out/exercise"
unzip -q "$out/material/review.zip" -d "$out/review"
cp "$lab/participant.py" "$out/"
python3 -I -S -B "$out/participant.py"
cmp "$out/answer.json" "$lab/first.json"
python3 -I -S -B "$out/review/compare.py" "$out/answer.json"
```

### Repeat on disposable local Ethernet

Build the image using the [ROUTE-003 procedure](../route-003/README.md)
and retain its full local ID in `image`. A build may require package
repositories. Run from the repository root on an isolated Linux Docker
host. Keep any partial archive. A fresh run will produce different
identities, handshakes, timing and possibly different retry counts.

```sh
set -eu
lab=experiments/route-006
out=$(mktemp -d)
for mode in steady left right split; do
  bash "$lab/capture.sh" "$image" "$out" "$mode"
  python3 -I -S -B experiments/route-005/unpack.py "$out/$mode.tar" "$out/$mode"
  python3 -I -B "$lab/audit6.py" "$out/$mode" "$mode"
done
```

The same team authored the wrappers, router, Go reader, Python checker
and local exercise. All four trials used one administrator, a common
clock, test state and one kernel. The local fault target was always an
initiator on all ports. Testing responder loss requires its surviving
neighbours to detect lost state without an administrative restart.
Neither wide-area recovery nor implementation independence is established.
