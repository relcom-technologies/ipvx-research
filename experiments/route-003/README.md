# ROUTE-003 · Choosing among twelve signed paths on 42 nodes

## Question

Can a router use all seven hops allowed by the BCP 0.2 path format,
change to a disjoint path on carrier loss without a registry write, and
then stop using each path as transit rights disappear? Can another
implementation verify the captured choices and envelopes?

## Procedure before measurement

Use one local operator, 42 logical nodes, separate keys, receive state
and in-memory journals. A single child runs them in a serial event loop.
Use 52 private Linux veth pairs in a disposable container with no external
network, host mounts or production keys. Use a read-only root, 1 CPU,
384 MiB of memory, 48 processes, 96 MiB of temporary storage, a 120 second
timeout and only NET_ADMIN and NET_RAW to set up the lab. Drop the child's
capabilities. Check all 104 link ends for absence of IP addresses and the
namespace for absence of routes. Remove all temporary links. Use a fresh
container in each direction, starting with node 1 as source.

Use endpoint 1 on the left and endpoint 2 on the right. For base b in
{3, 23} and j from 0 through 5, let q be the integer quotient j / 2.
The paths from left to right are the following node numbers.

```text
[1, b, b+1+q, b+4+j, b+10+j, b+16+q, b+19, 2]
```

Include both directions of every adjacency. The left group contains
the first three positions and the right group the last three. The two
middle positions belong to a transit group. These are three logical
policy regions with one synthetic registry, under one administration.
The two families share only endpoints. No node may have over four peers.
Every hop costs 1 in family 3 and 2 in family 23. Add j on the middle
link. Rank permitted choices as in [ROUTE-001](../route-001/README.md).
Use the original BCP core, including its four-peer limit, 64 route slots,
five-second local lifetime, signature checks and control frame limits.

1. Establish all 52 sessions with signed HELLO, CHALLENGE and CONFIRM.
   Space arrivals of HELLO at each receiver by at least one second.
   Anchor synthetic UTC second 2000000000 to elapsed monotonic time.
2. Advertise the two endpoints. Forward verified suffixes only toward
   the opposite side under the configured export policy. Each relay
   prepends its own edge and signs only for itself. Require 12 distinct
   usable paths at each source, with deterministic costs and ordering.
   Record cached advertisements and encoded bytes per router. Check a
   209-byte plaintext cannot be sent on any eight-node path.
3. Send 208 plaintext bytes as encrypted DATA via family 3, j=0.
   Require a new delivery after seven hops of exactly 1,514 Ethernet
   bytes each without FCS. Withhold the first receipt before transmission.
   Lower the relay ends of the two outer links of that family. Confirm
   local carrier loss at both endpoints. Leave registry state unchanged.
4. Trigger an immediate retry on observed carrier loss. Use the same
   logical request, a fresh packet and family 23, j=0. Require a duplicate
   at the destination and an authenticated phase-one receipt in return.
   From confirmation of the two carrier changes allow at most one second
   to choose a backup and two seconds to verify its receipt. Record
   time to lower the links separately. This is a scheduled two-link cut.
   Silent loss and distant failure detection are outside this run.
5. For each j in order from 0 through 5, supply an updated synthetic
   latest view revoking both directions of that family's middle link j.
   Keep the packet checkpoint fixed. After each of the first five updates
   require a fresh request and receipt through the next still-permitted
   lane. After the last update require no usable path in either direction.
   Do not refresh routes. Show the final decision is reached while the
   original routes are young enough to use. Check a counterfactual
   without withdrawals in separate state so expiry cannot explain refusal.
6. Require six unique deliveries, one duplicate, six receipts and no
   plaintext at a relay. Expect 156 setup frames, 136 advertisements,
   49 DATA frames and 42 receipt frames. Each receiving tap must observe
   the exact bytes delivered to the corresponding socket. Require matching
   link counters, zero drops, C99 decoding, Python replay and a Go check.
   Preserve any failed observation before revising the procedure.

Separately exercise lengths two through eight and the nine-node refusal
using local BCP sessions. Test each exact DATA size limit and one extra
byte. Fill a 64-entry cache under the control rate, try one more, then
exercise aging and recovery. No traffic from these probes belongs to the
captures. All keys are public fixtures. The experiment grants no live
permissions or standards status.

## Preparation failure and revised procedure

On 2026-12-19 the first attempt at `f2ac0562bd0b936bafcdb9d9e791e70c60b5c1e1`
stopped in the supervisor's isolation guard before any interface
creation or packet. Python raised AttributeError because a dictionary
keys view has no intersection method. There was no PCAP. Replace that
test with the keys view's isdisjoint operation. Check both a clean and
a colliding inventory in isolation before attempting source 1 again.
Keep all resource limits, guards and acceptance criteria unchanged.

## Incomplete capture and revised clock procedure

Source 1 at `706e037a09edaf4605336cae5cf16322768b8e2f` completed the
52 handshakes. The tap then stopped because its next wall-clock sample
was no greater than the last at microsecond precision. The partial
capture contains 156 setup frames and 14 advertisements. The failing
value was never stored. Equality and backward motion cannot be distinguished.
No DATA, carrier cut or valid performance measurement resulted.

For both new runs, sample a wall-time anchor once at startup. Timestamp
each PCAP record with that anchor plus measured monotonic elapsed time
at the tap. Record the separate raw wall samples for diagnosis. Require
strictly increasing PCAP times and each tap between the preceding and
current receive observations. Never clamp or increment a clock sample.
The synthetic UTC clock for BCP, monotonic deadlines, traffic, failure
injection and all acceptance bounds stay unchanged.

## Measurements on 2026-12-19

Both directions completed at `73035a91d0c6e27a0dae93ceb6412852911e9e6b`
on Linux ARM64. The local image ID was
`sha256:3f60d73a717ae9080c97c8c2232867d523ef1c48eee109831f17d5c76f4dd5e0`.
The [incomplete trace](evidence/incomplete.pcap) is separate. Neither
completed run had a nonincreasing raw wall sample.

| From the receiving taps and local observations | Source A (1) | Source B (2) |
| --- | ---: | ---: |
| Setup and control frames | 292 | 292 |
| DATA and receipt frames | 91 | 91 |
| Total Ethernet octets without FCS | 316282 | 316282 |
| Last setup reception to last ROUTE reception, µs | 118288 | 118312 |
| Cut request to confirmation at both ends, µs | 9720 | 7462 |
| Confirmation to selecting the backup, µs | 1558 | 1447 |
| Confirmation to duplicate delivery, µs | 3934 | 3529 |
| Confirmation to validating the receipt, µs | 7437 | 7080 |
| First route reception to final control, µs | 184085 | 179884 |

In both runs the preferred transmission reached the other endpoint before
the cut. The sender retried on carrier loss after the test withheld its
receipt. The destination recognized the same message and request hash
over the new path. Five subsequent deliveries increased the number of
distinct requests to six. After six synthetic updates both endpoints
refused further requests. A separate copy of the routing inputs with
the same time, surviving sessions and original rights still selected
family 23. Expiry alone cannot explain the refusal.

The following table covers all nodes after the 136 advertisements.
Bytes count cached BCP encodings, excluding Ethernet headers, decoded
objects, session state and journal data. There was no aggregation.

| Nodes | Count | Sessions per node | Cached routes per node | Bytes per node |
| --- | ---: | ---: | ---: | ---: |
| Endpoints | 2 | 2 | 12 | 14976 |
| Outer branch points | 4 | 4 | 7 | 7008 |
| Inner branch points | 12 | 3 | 3 | 2448 |
| Middle relays | 24 | 2 | 2 | 1488 |

A separate [bounds exercise](evidence/bounds.json) used synthetic
sessions. With MTU 1500 and a 16-byte authentication tag, the full
DATA format permits `784 − 72 × node_count` plaintext bytes. Actual
encryptions and deliveries reached 640, 568, 496, 424, 352, 280 and 208
bytes from two through eight nodes. Both selection and packet construction
rejected one extra byte. An eight-node advertised suffix was valid on
receipt but could not be extended to nine nodes for DATA.

With one peer advertising a single path at intervals of 1/16 second,
64 distinct encodings filled the route cache. The 65th was refused.
Its immediate replay hit the sequence check. At exactly five seconds
all 64 entries remained usable. At 5.0625 seconds 63 remained and a
new advertisement could refill the slot. This is a capacity limit on
encodings, even if they refer to one path. The current profile does
not reserve space for alternate destinations.

## Porting the replay without the implementation

Use [inputs.json](evidence/inputs.json) and the two little-endian Ethernet
captures [a](evidence/a/transfer.pcap) and [b](evidence/b/transfer.pcap).
The [implementation kit](../interop-001/README.md) includes all three.
Use its [BCP format](../../docs/proposals/bcp-0.2/README.md) and
[selection rule](../route-001/README.md). Files use lowercase hex and
integer microseconds. The fixture fixes the following local inputs.

1. Begin each trial with empty sessions and journals. Install the supplied
   profile, node public keys, directed edges, connections and 80-byte
   checkpoint as trusted synthetic C and L. The two connections permit
   every supplied edge, subject to current status, direction, role, traffic
   class, size and hop count. The three region labels describe topology
   only. No external consensus or registry calls are part of this test.
2. In capture order use `receiver[i]` as the receiving interface's node,
   including for broadcast HELLO. Each frame has one source, identified
   by the MAC in `interfaces`. Check capture SHA-256 before processing.
   Read `observed_us[i]` as local monotonic time since start. UTC seconds
   equal `utc + floor(observed_us[i] / 1000000)`. Update the sender's
   handshake state before replay at the receiving node. Check signatures,
   session and sequence at every hop. Cache only admitted advertisements.
3. At each `picked_us[k]` independently choose a path for the next group
   of seven frames. The first is DATA on the preferred path. The second
   retries it. The rest alternate receipts and fresh DATA. At
   `both_down_us` exclude the local links 1–3 and 2–22. For each of six
   `update_us` values install the corresponding `changes` entry in L.
   Replace only the named edge records by rule ID and advance the latest
   checkpoint. C stays unchanged. After the last update, at `control_us`,
   check no path is permitted either way. Compare with a separately
   initialized original-policy control at the same time and link state.
4. To reproduce endpoint checks, H means SHA-256 of exact ASCII bytes.
   Use unpadded decimal IDs. For node n, the public lab seeds are
   `H("IPvX/ROUTE-003/sign/" || n)` for Ed25519 and
   `H("IPvX/ROUTE-003/encrypt/" || n)` for X25519. The message ID is
   `H("IPvX/ROUTE-003/message/" || source || "/" || j)`. For byte
   index i from 0 to 207 expect `(i + 17 × source + 11 × j) mod 251`.
   Match the phase-one empty receipt to the original request. Preserve
   immutable bytes through each hop. Never reuse these test keys.

## Reproduction from a source checkout

Use the pinned Python dependencies, Go 1.26 and the repository root.
No external network is needed for review. The [Python replay](verify_mesh.py)
recomputes route choice with C and changing L, delivery and refusal.
The [Go reader](../interop-001/goreceiver/mesh_capture_test.go) checks the
original C, signatures, session transcripts, route extensions, sequence
replay, all forwarded packets and decrypted contents. It does not derive
the scheduled L updates. Both programs share one operator. C99 checks
structure. The child clock, carrier events and synthetic state injections
are local reports. They cannot be established by a packet capture alone.

```sh
set -eu
lab=experiments/route-003
python3 -B -m unittest discover -s "$lab" -v
python3 -I -B "$lab/verify_mesh.py" "$lab/evidence/a" 1
python3 -I -B "$lab/verify_mesh.py" "$lab/evidence/b" 2
python3 -I -B "$lab/inputs.py" | cmp - "$lab/evidence/inputs.json"
python3 -I -B "$lab/bounds.py" | cmp - "$lab/evidence/bounds.json"
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -tags stacklab -count=1 -run '^TestEthernetMeshCapture$' .)
```

For a new local trial, stage only the five build inputs. Building may
require access to package repositories. Use a disposable local Linux
Docker environment. The two runs prohibit external networking. Preserve
partial archives on failure. New sessions and ciphertext will differ.

```sh
set -eu
lab=experiments/route-003
out=$(mktemp -d)
mkdir "$out/build"
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$out/build"
cp experiments/stack-002/ethernet.Dockerfile "$out/build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$out/build")
for n in 1 2; do
  if test "$n" = 1; then trial=a; else trial=b; fi
  bash "$lab/capture.sh" "$image" "$out" "$n"
  python3 -I -S -B "$lab/unpack.py" "$out/$trial.tar" "$out/$trial"
  python3 -I -B "$lab/verify_mesh.py" "$out/$trial" "$n"
done
```

The measured intervals include local scheduling in one process with
prelearned alternatives. This does not measure a wide-area network,
independent operators, dynamic route aggregation, silent-failure
convergence, line rate, memory consumption or finality latency. The
test used a few short messages. The 1 GB acceptance transfer is open.
