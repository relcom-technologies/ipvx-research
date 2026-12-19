# INTEROP-007 · Replacing a transit router from the distributed manual

## Procedure before comparison

Can an implementer build a forwarding component from a manual, pass
recorded traffic unchanged except for hop fields and take over a relay
on **both** active and failover paths? Use the public input kit from
`54f3617503acee72341d9e2a3e4afd566001ff8b` (SHA-256
`5ca160fe103b0e8c8896d1d911f637491d9e43edf3ab26f99e8e83a84ab20ef4`) plus the
[relay interface](relay.md). Supply only those documents and inputs to
a fresh assistant context writing the C99 core. Keep the Go and Python
sources, answers, reviewer feedback and new cases away from it until
its first program has been saved. Enforce separation by instructions.
Use separate work for the host adapter, case generator and replay.
This is one team under one operator. It cannot certify independent
authorship or satisfy the multi-operator acceptance exercise.

1. Save source digests before comparison. On the host and Linux ARM64,
   compile with strict C99 warnings and OpenSSL 3. Compare every
   creation, renewal, expiry decision, rejected frame and forwarded
   byte digest against a separately prepared reference. Include
   valid link authentication on malformed records, directional
   replay checks, grant boundaries, a short final chunk, reverse ACK,
   an alternate path starting away from zero and irrevocable failure.
   Repeat with a fresh seed. Reject any output write on failure.
2. Replay all ten short [STREAM-003](../stream-003/README.md)
   captures offline. For all twelve interior nodes test the output
   against each available next ingress including its new link MAC.
   Identify deliberate holds at node 7 separately. Account for all
   arrivals. A routing decision cannot establish endpoint decryption.
3. For live local trials use the STREAM-003 setup, timers, capture
   rules, 42 logical nodes, 52 private Ethernet pairs, 14 workers,
   single controller, synthetic identities and ordered delivery.
   Replace the forwarding decisions at **4** on the primary and
   **27** on the alternate with the new core. Both nodes use a small
   Python adapter for inherited sockets, local grants and recording.
   Leave 7 on Go for the original fault injection. Node 1 runs the Go
   endpoint and node 2 runs Python. Swap source and receiver for
   each short fault. Reversing the source changes both transit roles.
   The new relays receive no content keys or fault instructions.
4. Use a disposable read-only Linux ARM64 container for each trial.
   No mounts from the host, external network, deployment, wallets
   or real keys. Limit the container to 4 CPUs, 2560 MiB of memory,
   192 tasks, 1400 MiB temporary filesystems and 220 seconds.
   Run the compiler separately. Drop capabilities before the traffic
   phase. Require no network-layer addresses or routes, all carriers
   up, zero reported drops and private interface cleanup.
5. For 40,961 bytes first test `prefix1`, `prefix4`, `prefix7`,
   `ack` and `final` with source 1 then 2 for each. Compare the
   complete traces again before two 1,000,000,000-byte trials,
   source 1 with `prefix7` then source 2 with `final`. Require relay
   termination, automatic retry on the other path, a replacement ACK
   within two seconds of the original attempt (seven for final),
   no duplicate writes, full file hash agreement after reopening and
   the STREAM-003 link, timing and control checks. Match worker
   grants to actual controller renewals and count every forwarded
   record at both replacement nodes. Retain all control captures,
   short ingress records and boundary samples for the large trials.

Stop at the first discrepancy. Preserve failures and amend the
procedure before repeating a failed comparison or trial. Publish
the evidence with limits. The control process, sockets and other
workers remain in the lab. These tests cover orderly retransmission
on one network, without congestion or live registry updates. They
do not establish independent deployment, production key management,
crash durability, a wire allocation, or a release decision.

## Results on 2026-12-19

The later [deadline clarification](../stream-003/README.md#sender-deadline-clarification)
requires recovery strictly before the two or seven second limit.
All twelve recorded recovery times also meet that interpretation.

[Procedure at bc699c7](https://github.com/relcom-technologies/ipvx-research/tree/bc699c767290e7381f6597b469edd8d23d0695c9/experiments/interop-007) ·
[First source at 40c166a](https://github.com/relcom-technologies/ipvx-research/tree/40c166ab57a679c472ebfc6070993f773f761c98/experiments/interop-007) ·
[Trial code at f56f1dd](https://github.com/relcom-technologies/ipvx-research/tree/f56f1dde566cd3a1189c617bbdb7c02d210089c8/experiments/interop-007)

The first [C core](relay.c) passed both comparisons unchanged.
[Implementation notes](notes.md) record the assumptions. The source
SHA-256 was `3215ac87f25b3fa232c7ea1c8102b18e86f1179ab6555556c97f6cee44067e22`
and [header](relay.h) SHA-256 was
`bc5a43d0b30cd06ec3c4dc3624438720d663f34209e57b877863c8694b4ce7a2`.
The original macOS ARM64 build used Apple Clang 21.0.0 and OpenSSL
3.6.4. Two isolated Linux ARM64 builds with GCC 14.2.0 and OpenSSL
3.5.10 headers gave identical outputs. The [build script](build.sh)
also reproduced those bytes. The runtime carried OpenSSL 3.5.9.

| Recorded artifact | SHA-256 |
| --- | --- |
| Linux C shared library | `de3e88b68fe016b6a92a9d65979490323dbfc31418ce49a571d1414d3e7e9784` |
| Linux Go worker | `5612889e428d1dac7406e0fb5d3e4e227688cffce6405434228f42d90a4ec1cb` |
| Local runtime image ID | `fdf42160aec1f72aa7fd2efcd57bffeba5fcb1576de14852b25a00fac0effc7c` |
| Local compiler image ID | `ce993b34eaab7810e3b08c62b1710e40d85a2d65fa8a7e18b1ce74a8a3d03f1d` |

Image IDs identify the tested local builds. The package repositories
can change, so record new IDs when repeating the builds.

### Portable comparisons

The [generator](generate.py) prescribes outcomes separately from
the [C runner](answer.py) and [reviewer](check_transit.py). A second
parser checks the examples in [test_vectors.py](test_vectors.py).
One shell launch lost its interpreter lookup before invoking a reader.
The first actual comparisons used that same generated set. macOS
and Linux each produced the exact reference bytes on both sets.
The second changes keys and opaque bytes, keeping the decision schedule.

| Set | Input SHA-256 | Answer SHA-256 |
| --- | --- | --- |
| Distributed | `97ad82c1b33758328903dc1ab7d0c99a1f5287d8226f571157c4803aa3cb3d02` | `2a89f2bbed4c66c9a61b3a9e9ff664394ad71b3bcf1397d46afa71f0fc8ede1e` |
| New seed | `023444b25802933b903490cc20420f662991ccf0f6d5b75a4bf8e4ba44e41384` | `7bacddd24912efa94e7d28342fba18153e80e6132ae14d5b40ea93e6770266e0` |

Each set had 198 creations, including 27 refusals, 329 grants,
287 time queries and 362 frame calls. There were 249 successful
forwarding results and 113 refused frames. The cases cover all six
interior positions in both lanes, source orders and traffic directions.

The [complete replay](replay.py) accounted for 3,052 ingress frames
in the ten short STREAM-003 trials. Of these, 422 arrived at endpoints
and 2,630 at relays. The alternative implementation matched the next
recorded arrival byte for byte in all 2,602 observable forwards
(3,202,828 bytes). For 28 deliberate holds there was no onward record.
These are neither matches nor missing traffic. The same accounting
held on the new short trials after switching the two live roles.

### Isolated replacement trials

All [twelve trials](evidence) finished in order. The first ten used
3,564 BCP control frames, 3,052 bulk frames and 436 forwards through the
two replacement cores. For loss in the middle, recovery took 1.003703
to 1.013683 seconds. For a lost final ACK it took 5.004180 to 5.006449
seconds. The sender timer includes the deliberate wait.

| 1,000,000,000 bytes | Control frames | Bulk frames | C at 4 | C at 27 | Wait + retry (s) | Sender (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [1 to 2, seven chunks delivered](evidence/a-1000000000-prefix7/run.json) | 866 | 6,152,401 | 439,460 | 439,455 | 1.004935 | 39.167982 |
| [2 to 1, last ACK lost](evidence/b-1000000000-final/run.json) | 1,230 | 6,152,366 | 878,907 | 3 | 5.008242 | 50.653201 |

In the first case failover began at byte 499,998,720. The receiver
compared 8,960 bytes already written. In the reverse case it had the
entire object. The last two chunks, 2,560 bytes total, were checked
again. Only these two DATA frames and the final digest ACK crossed
node 27 in that trial. At retry the primary grant had already expired.
Both reopened files matched SHA-256
`92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e`.
The interface counters showed no drops.

The [host](host.py) records the local library digest and one tuple
per applied grant in `transit.grants`. Each tuple contains local
processing time, exclusive deadline, frames sent, first receive time
and last pre-write check time in microseconds. The last two fields
are zero for idle intervals. The controller checks signed BCP route
advertisements. Its local grant messages are trusted pipe records
without a separate signature. Each replacement holds four link keys,
one path context, no payload key and no other lane's state. The
[trial checker](trial.py) reconciles these observations against the
controller, other workers, expected geometry and link totals.

The Linux trials used the original shared test authority and controller.
Only the forwarding logic changed at two routers. Each worker used one
C instance behind a Python socket adapter. Only 262 and 227 bulk samples
respectively were retained from the long transfers. They expose 33,280
distinct payload bytes in each direction. Complete per-link hashes,
file checks and counters provide complementary evidence. One observation
per fault does not determine relative performance or public network
behavior. Independent administration, an independently authored stack,
live policy change and licensing remain open.

## Repeat without launching the network

Use Python 3.13 and the locked [dependencies](../../adapters/bcp02/requirements.lock)
for the trace readers. The first three commands after compilation need only
Python's standard library. Run from the repository root with OpenSSL 3
development headers. On macOS use `-dynamiclib` in place of `-shared` and
add the include and library search paths of your OpenSSL installation.
The library path must be absolute. Only load a local trusted build.
The reviewer reads JSON and never loads a submitted executable.

```bash
set -euo pipefail
out=$(mktemp -d)
lab=experiments/interop-007
export IPVX_RELAY="$out/relay.so"
export IPVX_RELAY_SHA=de3e88b68fe016b6a92a9d65979490323dbfc31418ce49a571d1414d3e7e9784
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic -fPIC -shared \
  "$lab/relay.c" -lcrypto -o "$IPVX_RELAY"
python3 -I -S -B "$lab/answer.py" "$IPVX_RELAY" "$lab/cases.json" > "$out/transit-answer.json"
python3 -I -S -B "$lab/check_transit.py" "$out/transit-answer.json"
python3 -I -S -B "$lab/generate.py" "$out/new" 11718be3ef078909220991e0542ac917676be726030586d2
python3 -I -S -B "$lab/answer.py" "$IPVX_RELAY" "$out/new/cases.json" | cmp - "$out/new/oracle.json"
python3 -I -B "$lab/replay.py" "$IPVX_RELAY"
python3 -I -B "$lab/replay.py" "$IPVX_RELAY" "$lab/evidence" "$IPVX_RELAY_SHA"
python3 -B -m unittest discover -s "$lab" -v
```

The recorded Linux hash identifies the captured build. The local
binary used to replay the frames can differ. The reviewer returns
0 for a match, 1 for discrepancies and 2 for invalid input. In
`first_difference`, 0 denotes creation. Steps are numbered from 1.
Keep the answer file outside the reviewer directory.

## Repeat the isolated Ethernet trials

Use the [STREAM-002 preparation](../stream-002/README.md) to set
`IMAGE` to an existing runtime image ID on a private Linux ARM64 lab.
Use the local replay library above. Build the compiler image before
disconnecting the lab. Only that image build needs package downloads.
Use a fresh output directory and stop on the first failure.

```bash
set -euo pipefail
lab=experiments/interop-007
d=$(mktemp -d)
docker build --iidfile "$d/compiler-id" - < "$lab/compiler.Dockerfile"
mkdir "$d/live"
bash "$lab/build.sh" "$(cat "$d/compiler-id")" "$d/live"
(cd experiments/stream-002 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -buildvcs=false -trimpath -o "$d/live/worker" .)
digest=$(shasum -a 256 "$d/live/relay.so" | cut -d ' ' -f1)
transit_trial() {
  local label=a
  if test "$1" = 2; then label=b; fi
  local record="$d/live/$label-$2-$3"
  bash "$lab/capture.sh" "$IMAGE" "$d/live" "$@"
  python3 -I -S -B experiments/stream-002/unpack.py "$record.tar" "$record"
  python3 -I -B "$lab/trial.py" "$record" "$@" "$digest" "$IPVX_RELAY"
  sleep 1
}
for mode in prefix1 prefix4 prefix7 ack final; do
  for source in 1 2; do transit_trial "$source" 40961 "$mode"; done
done
python3 -I -B "$lab/replay.py" "$IPVX_RELAY" "$d/live" "$digest"
transit_trial 1 1000000000 prefix7
transit_trial 2 1000000000 final
```
