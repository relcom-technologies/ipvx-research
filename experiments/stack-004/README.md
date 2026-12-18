# STACK-004 · Autonomous failover and checkpoint handover

A local test of the [IPvX roadmap](../../docs/ipvx-roadmap.md) using the
[BOOTSTRAP-002](../bootstrap-002/README.md) issuer and four virtual data
links from [STACK-002](../stack-002/README.md). One isolated Linux network
namespace, no IP addresses on the eight virtual pairs, no external traffic.
One operator controls enrollment, synthetic checkpoints and fault injection.
This does not test blockchain finality or independent implementations.

## Procedure and acceptance bounds

Run the product of two senders (A and B), two failure modes (carrier
loss and silent relay exit) and two signed transitions (renewal and
withdrawal). Start a fresh container and device keys for each of the
eight runs. The 8,193-byte object has byte i equal to i modulo 251.
Do not change BCP 0.2 or the signed message formats.

1. Complete local enrollment and initial handshakes and advertisements
   as in BOOTSTRAP-002. The controller schedules these initial steps
   through pipes. Arm the sender and sign the stream manifest. Give
   each process the same monotonic origin. Close all command pipes.
   Actors now select on their bound raw Ethernet descriptors, inspect
   local carrier and run their own STREAM-001 timers. The only remaining
   pipes carry observations out of the actors.
2. Use the first DATA to R and its return RECEIPT. After verifying the
   receipt at R, exit before forwarding it. Record R's last decision time.
   For carrier loss the fixture takes R's two interfaces down after exit.
   For a silent exit they stay up. The supervisor never tells the endpoints
   which path failed, which route to take or when to retry.
3. On loss of carrier exclude that neighbour for this transfer. In the
   silent case, when the first one-second receipt deadline expires, the
   sender excludes its prior first hop. A verified duplicate with the same
   message and request hash via another relay lets the receiver exclude
   the previous return hop. This is a conservative test policy for the
   first outstanding chunk. Missing a receipt does not prove a relay failed.
   A hint can only remove a candidate. Normal signed route, session, state
   and policy checks must still authorize each hop.
4. Require the same logical message, a new packet ID, one duplicate, and an
   authenticated receipt through S **before** any new registry statement.
   Limit the time from R's last decision to that receipt to 2,000 ms on
   the shared monotonic clock. For cut links require both endpoints to
   detect loss within 500 ms of observing R's process exit at the controller.
   The latter includes the cost of disabling the two veth ends. There is
   no requirement for exact wakeup at the 8 ms idle polling interval.
5. The source pauses itself at the first confirmed 128-byte boundary.
   The issuer advances the signed state only after that confirmation.
   For early withdrawal it closes the connection at height 2. Require
   refusal of the next chunk at the source and a local path denial at S.
   No further BCP frame, success statement or completed object is allowed.
6. For renewal, deliver height 2 to the destination, source and S in
   order, checking each installation. Require an authenticated direct
   successor with identical registrations and rights, both name proofs
   checked against its root, and a quiescent application window. Promote
   the packet checkpoint, keep the journal, clock floor, admission rate
   limits and transfer state, and discard prior sessions, replay floors
   for discarded sessions, handshake state and routes. S initiates two
   new handshakes. Each endpoint signs a fresh origin. S sends the suffixes
   after both origins arrive. The sender resumes on the new route.
   Preserve eight-slot flow control and require all 65 receipts, 65 unique
   deliveries and matching signed hashes.
7. Hold one final, still unprocessed test packet at S. Publish withdrawal
   at height 3, then require POLICY_DENIED for the held packet at S and
   NO_AUTHORIZED_ROUTE for a fresh attempt at the sender. The current
   fixture has a 4 s autonomous phase deadline, before route cache expiry.
   Report timestamps in microseconds relative to activation. Registry
   timestamps start at synthetic UTC second 2000000000.
8. Require C99 parsing, exact Linux per-interface packet and byte counts
   and zero drops. Early withdrawal requires 27 data-link frames and 15
   issuer frames. Renewal requires 294 and 18. PCAP times are controller
   read times. Preserve FIFO order per directed link, without inferring
   a global order between concurrent links. Drain the taps before issuer
   transitions. Neither captures nor agent reports independently prove
   the claimed fault, timing, endpoint administration or delivery of plaintext.

## Reproduce locally

Use the [STACK-002 build](../stack-002/README.md#reproduce-locally) on
a disposable, isolated local Docker engine. Use each combination once,
with a new output file. No host paths are mounted. The controller has
only NET_ADMIN and NET_RAW within the container. Actors drop both and
can only use descriptors opened by the controller. No live service or
production credentials are used. Check the pipeline exit status before
opening any output. Inspect archive members and sizes first.

```sh
set -eC
set -o pipefail
source_slot=A
fault=carrier
transition=refresh
COPYFILE_DISABLE=1 tar -cf - \
  bcp/__init__.py bcp/build.py bcp/core.py bcp/journal.py bcp/state.py bcp/wire.py \
  runners/bcp02/routes.py experiments/bootstrap-001/bootstrap.py \
  experiments/route-001/select_path.py experiments/stream-001/transfer.py \
  experiments/compact-001/compact.py experiments/name-001/names.py \
  experiments/name-001/vectors.py experiments/name-001/model.py \
  experiments/stack-001/network.py experiments/stack-001/peer.py experiments/stack-001/exercise.py \
  experiments/stack-002/links.py experiments/stack-002/actor.py \
  experiments/stack-002/ethernet.py experiments/stack-002/record.py \
  experiments/bootstrap-002/link_record.py experiments/bootstrap-002/boot_links.py \
  experiments/bootstrap-002/boot_actor.py experiments/bootstrap-002/native_lab.py \
  experiments/stack-004/live.py experiments/stack-004/autonomous.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
  --pids-limit 24 --memory 256m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
  -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; timeout 60 /opt/lab/bin/python -I -B experiments/stack-004/autonomous.py "$1" "$2" "$3" > report.json; tar cf - report.json transfer.pcap boot.pcap' lab "$source_slot" "$fault" "$transition" > "auto-$source_slot-$fault-$transition.tar"
```

Allowed values are A or B, carrier or silent, refresh or withdraw.
The archive contains report.json, transfer.pcap and boot.pcap.
The larger count includes the initial 20-frame setup, three frames
through the primary path, four through the backup before cutover, ten
new handshake and route frames, 64 four-frame exchanges and one final
refused probe.

## Initial trials

In the first carrier trial the capture loop tried to read a tap on an
administratively down R port. Linux returned ENETDOWN, and the other
actors reached the deadline. The controller now drains the first three
frames before lowering those ports and excludes their two receive taps.
It checks all interface counters, including the retired ports. Separate
smoke tests then exercised forward renewal and reverse early withdrawal.
Explicit drain barriers also precede both signed transitions in the full
matrix. Retain the failure separately from any later results.

## Recorded runs on 2026-12-18

All eight combinations used revision
`65cc13943df689aa317458aceeb9e52cafe2f700` and local image
`sha256:ac3528efb50c33ea0bfe56d0dc81b924161c8b3438503741a323492062df7521`.
Times below are local actor reports in microseconds. The recovery interval
starts at R's last decision, immediately before discarding the receipt,
and ends at the sender's first confirmed prefix through S. Renewal measures
from the issuer's start of distribution of height 2 until the source accepts
the replacement advertisement. It excludes time to produce the signed state.

| Source | Failure | Change | Recovery µs | Renewal µs | Confirmed bytes |
|---|---|---|---:|---:|---:|
| A | Carrier | [Renew](evidence/a-carrier-refresh/report.json) | 1,015,633 | 18,315 | 8,193 |
| A | Carrier | [Withdraw](evidence/a-carrier-withdraw/report.json) | 1,019,055 | — | 128 |
| A | Silent | [Renew](evidence/a-silent-refresh/report.json) | 1,014,474 | 16,062 | 8,193 |
| A | Silent | [Withdraw](evidence/a-silent-withdraw/report.json) | 1,013,788 | — | 128 |
| B | Carrier | [Renew](evidence/b-carrier-refresh/report.json) | 1,015,729 | 18,474 | 8,193 |
| B | Carrier | [Withdraw](evidence/b-carrier-withdraw/report.json) | 1,005,973 | — | 128 |
| B | Silent | [Renew](evidence/b-silent-refresh/report.json) | 1,013,977 | 18,688 | 8,193 |
| B | Silent | [Withdraw](evidence/b-silent-withdraw/report.json) | 1,012,079 | — | 128 |

Both endpoints observed carrier loss 939–4,938 µs after the controller
reaped R, including the link changes. Both failure modes waited for the
same STREAM-001 retry timer. Silent failure produced suspicion at the
sender and a corresponding path change at the receiver after a verified
duplicate. The sender cannot identify which component lost the return
traffic. These eight trials cannot establish a general availability bound.

Each renewal used 309,284 Ethernet bytes on the data links and 10,566
on issuer links. Each early withdrawal used 16,012 and 7,749 respectively.
No new data frame followed the withdrawal. The early case checks the
relay's policy locally. The late case checks an actual held packet.

### Offline verification

Run from the root with the BCP dependencies installed. No Docker or
network privileges are needed. The first command checks all eight trials
and rejection cases. The second audits a single directory.

```sh
python3 -B -m unittest discover -s experiments/stack-004 -v
python3 -I -B experiments/stack-004/verify_live.py experiments/stack-004/evidence/a-silent-refresh
```

The verifier reconstructs each height from the enrollment frames and
witness signatures. It checks per-port control bytes, state commitments,
name proofs, checkpoint and session changes, hop and source signatures,
path bindings, request hashes from the public input pattern, endpoint
statements, retries, packet IDs, link sequences and byte counts. It
compares reported clock readings and event order with the declared bounds.
Only a complete transfer has a signed receiver statement. The public
capture contains ciphertext. The verifier cannot decrypt it or validate
reported timing independently of the test host.

### Scope

The standby route was announced before transfer. Link exclusion lasts for
this experiment. There is no proof of recovery from congestion, ambiguous
multi-hop loss, simultaneous loss of both paths or reintegration of a
returning relay. The application pauses at a declared drained boundary.
The unchanged registry is reaffirmed under a new signed checkpoint. Other
changes stop this handover. There is no transparent migration of a live
window or durable recovery across checkpoint changes. The test stops
before the local five-second route cache deadline. Longer transfers
require fresh advertisements and further session renewal checks.
