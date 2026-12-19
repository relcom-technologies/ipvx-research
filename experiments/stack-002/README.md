# STACK-002, local Ethernet failover

**Experimental, 2026-12-18.** Run the [STACK-001](../stack-001/README.md)
procedure across four point-to-point Linux veth pairs instead of passing
the frame through the parent. Use the full experimental BCP 0.2 framing.
Compact records have no assigned EtherType here. The test runs offline
with a synthetic registry, test witnesses, naming proofs and logical
protocol time. It does not launch NET-001-F, NET-001-L or any service.

## Procedure

- The container has no external network, no host mounts, a read-only
  root and a temporary filesystem limited to 96 MiB. The controller checks
  the environment, creates only A–R, R–B, A–S and S–B, disables address
  generation before link up and checks for no addresses on those interfaces
  and no routes. Each pair uses a 1500-byte MTU. All four nodes share one
  network namespace. The loopback interface is separate.
- The controller passes two bound AF_PACKET descriptors to each actor.
  Before handling any request or generating keys each actor clears its
  effective, permitted and inheritable capabilities. It rejects creation
  of new sockets through a Python audit hook. The privileged controller
  retains setup and observation rights. This is not a security sandbox
  for running untrusted device software.
- The actor queues at most eight frames and returns only a ticket, target,
  type and length. Commands, test trust material, names and observations
  travel via pipes. Link bytes travel directly through the veth pair.
  The recipient obtains the bytes from its own bound descriptor. Every
  frame uses EtherType 0x88B5. No IP encapsulation is used.
- Follow the same signed boot, name lookup, session setup, route choice,
  HPKE delivery, receipt and withdrawal procedure as STACK-001. Withhold
  one receipt at the sender of that receipt. Stop relay R, take its two
  test interfaces down and check for carrier loss at the endpoints. A
  controller command schedules the observation. This does not measure
  autonomous detection latency. No registry update occurs during failover.
- Require the same message ID with a fresh packet ID for the retry through
  S, exactly one duplicate, complete receipts and matching SHA-256 values.
  A subsequent connection withdrawal must lead to POLICY_DENIED at S and
  NO_AUTHORIZED_ROUTE at the source. Stop on any discrepancy.
- A separate receive socket at every interface tap records a copy of each
  frame in test order. PCAP timestamps come from the controller read clock.
  Require the [WIRE-001 C reader](../wire-001/README.md) to accept every
  frame structurally and agree on counts per type and total Ethernet bytes.
  Require exact packet and byte deltas in both directions at every veth end
  with no kernel drops. The missing receipt was never sent. Remove the
  links and check the initial network conditions before printing results.

## Planned checks

A short 8193-byte check from A completed with 283 frames and 304124
Ethernet bytes. Only its counters and digest were retained. Repeat with
B as sender and preserve a small capture for independent offline parsing.
Then transfer **1,000,000 bytes** in each direction in separate containers,
each with new keys. Use the deterministic byte at offset i equal to i
modulo 251. Keep the two large captures locally with their checksums.
A million-byte run must have 7813 unique chunks, 7813 completed receipts,
one duplicate, a missing receipt at chunk 3908 and 31275 frames.
These are local virtual links. Production throughput, external operators,
physical links, independent authorship and the 1 GB acceptance exercise
are outside this experiment.

## Public evidence extension

The original runs at `8f14e38` did not export test public keys. They
support structural replay only. For signature replay run the same three
cases with an additional public evidence record. Keep the four test
witness keys, both signed states, registration public keys, name proofs
and test stream identifier. The source and receiver each sign their own
statement using [record.py](record.py) at start and completion. The
statements bind stage, initial checkpoint, endpoint identity, stream,
size and digest. They are test evidence outside the BCP wire format.
Never use private application data in this fixture. A verifier may
reconstruct the public chunk hashes but has no decryption keys.

## Results on 2026-12-18

The [initial check](a-small.json), [reverse check](evidence/b-small.json),
[forward](evidence/a-full.json) and [reverse](evidence/b-full.json)
transfers at `8f14e38e5f4272ff19955a1cf61ce8ef9e615d21` completed.
The table reports the subsequent public evidence extension at
`e4417bd145706bd94f1dc3f7bfc102cee1fa3f62`. Both series ran on ARM64
Linux with Python 3.12.16 and the same local image
`sha256:a1715f08fbbde9b9a5a5ea27ac0ea4d1b035432ae896cd327cfcdfd40b345132`.
Docker rejected the initial streamed build context. Staging those same
five files in a temporary directory fixed the build.

| Sender | Stream bytes | Ethernet frames | Ethernet bytes | Local transfer ms |
|---|---:|---:|---:|---:|
| [B](evidence/signed-small.json) | 8193 | 283 | 304124 | 374 |
| [A](evidence/signed-a.json) | 1000000 | 31275 | 35232234 | 37718 |
| [B](evidence/signed-b.json) | 1000000 | 31275 | 35232234 | 27669 |

Both million-byte payloads had SHA-256
`2c030d49ec131bfbbb446ad21e7a2f12cdb4f2f4f3fda3ac709dd2e68a4646c7`.
Each run switched from R to S after one deliberately withheld receipt.
The endpoints checked carrier loss. The C parser, controller and kernel
counts agreed. Each link row lists transmitted packets, transmitted
bytes, received packets, received bytes, transmit drops and receive drops.
The clock includes local scheduling and tap recording. These timings do
not isolate link throughput.

## Replay without Docker

The [short capture](evidence/signed-small.pcap) accompanies its report.
The two large captures were checked locally with [replay.py](replay.py)
and are retained in a separate review package. Each report includes
the corresponding capture digest. Use Python 3.13 with dependencies from
[the core lock](../../bcp/requirements.lock) and run from the root.

```sh
python3 -I -B experiments/stack-002/replay.py experiments/stack-002/evidence/signed-small.json experiments/stack-002/evidence/signed-small.pcap
python3 -B -m unittest discover -s experiments/stack-002 -v
```

The verifier checks both checkpoint commitments against the supplied
test witnesses, both name proofs, endpoint statements and public chunk
hashes. It verifies all control, hop, source and route signatures,
session sequences and unchanged forwarded fields. It expects exactly
one retry over S, followed by the remaining traffic over S and a final
withdrawal probe with no forwarded copy. It compares the contents against
the C and interface counts. CI replays all 283 frames and exercises
negative tests. For the two large reports CI checks only the public
states, endpoint statements and counters.

The keys are included as test inputs. Self-consistency does not establish
external authority. The verifier cannot decrypt traffic, prove the
absence of unrecorded traffic or establish the local rejection codes
from the capture. Those codes are observations by the harness. The
signed statements attest the endpoints' reported digests.

## Reproduce locally

Use a disposable local Linux Docker engine with veth support. Run from
the repository root. Build dependencies first. The five selected build
inputs include only the recipe, C reader and dependency lock.

```sh
set -eu
build=$(mktemp -d)
lab=experiments/stack-002
COPYFILE_DISABLE=1 tar -cf - "$lab/ethernet.Dockerfile" \
  experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$build"
image=$(docker build --quiet -f "$build/$lab/ethernet.Dockerfile" "$build")
```

For each run choose a new output file. Replace `B 8193` below with
`A 1000000` or `B 1000000` for the larger transfers. The output archive
contains the JSON report and the public test traffic only.

```sh
set -C
COPYFILE_DISABLE=1 tar -cf - \
  bcp/__init__.py bcp/build.py bcp/core.py bcp/journal.py bcp/state.py bcp/wire.py \
  runners/bcp02/routes.py experiments/bootstrap-001/bootstrap.py \
  experiments/route-001/select_path.py experiments/stream-001/transfer.py \
  experiments/compact-001/compact.py experiments/name-001/names.py \
  experiments/name-001/vectors.py experiments/name-001/model.py \
  experiments/stack-001/network.py experiments/stack-001/peer.py experiments/stack-001/exercise.py \
  "$lab/links.py" "$lab/actor.py" "$lab/ethernet.py" "$lab/record.py" |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
  --pids-limit 24 --memory 256m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
  -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; timeout 240 /opt/lab/bin/python -I -B experiments/stack-002/ethernet.py B 8193 > report.json; tar cf - report.json fixture.pcap' > b-small.tar
```

Inspect the exit status before using the archive. The ordinary CI workflow
never requests these capabilities. Do not run these programs against a
host interface, a shared network namespace or the dedicated stand.
