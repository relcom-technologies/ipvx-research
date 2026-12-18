# COMPACT-004 · Mixed deployments over Ethernet

Proposed lab transport for the [COMPACT-003](../compact-003/README.md)
readiness procedure. This experiment targets the [open implementation
roadmap](../../docs/ipvx-roadmap.md). It makes no assignment for public
networks. The current BCP profile and its signed inputs stay unchanged.

## Procedure for the isolated fixture

Keep full and IXC1 data on the existing experimental 0x88B5 socket.
On each upgraded port only, bind a second raw Ethernet socket to
0x88B6 on the **same interface**. Use this type only on the private
point-to-point pairs of this experiment. A READY frame has exactly
146 bytes excluding FCS. Reverse the admitted seed's source and
destination MAC addresses, append 88 b6, then the 132 COMPACT-003
bytes. Send once after first successful full admission. Never forward a
READY, echo it, install a route from it or expose it to the BCP parser.

Each transmitter looks for a pending READY on its own outgoing port
before sending another DATA or RECEIPT. No blocking wait. Verify the
interface, addresses, context, seed digest, age and neighbour signature.
Track how many full packets preceded activation per context. Use the
original authenticated sessions and the first full packet as the only
seed. No reconfiguration on later full packets. Use only full frames
for the eight outstanding retries. Always propagate a full input as
full. On a new session, old responses have no matching pending seed.
Never accept compact input without prior admitted context. The same
packet, hop, path, expiry, authorization and duplicate checks apply.

A baseline participant is the unmodified STACK-007 Python actor or
the Go actor from revision `d61a6aae23c7a8cbd942eb7e7201d2cee19ad441`
in STACK-007 mode. These actors have no readiness file descriptors,
configuration or callback. No participant gets a peer support mask.
The supervisor supplies its own mode to each actor at launch, then
closes command pipes after activation.

## Plan before execution

Use [STACK-007](../stack-007/README.md) with its private Linux veth
pairs, no external network, synthetic issuer, fixed resource limits,
independent monotonic clocks, real receipt timeouts, eight losses at R
and a two-second bound for recovery of all eight via S. Replace both
S sessions and routes after recovery. Finish the stream and hold one
test request across withdrawal. Require the original endpoint digest
and signatures, exactly four duplicates, source and relay refusal, and
zero kernel drops. Stop at a failed trial and record the reason before
any repeat.

The support string gives one bit each for A, B, R and S, in that order.
A runs Go, B runs Python. Run the following trials.

| Source | Go relay | R fault | Support | Additional fault | Application bytes |
|---|---|---|---|---|---:|
| A | R | carrier | all 16 masks | none | 8193 |
| B | S | silent | all 16 masks | none | 8193 |
| A | S | silent | 1111 | ignore, alter | 8193 |
| B | R | carrier | 1111 | ignore, alter | 8193 |
| A | R | carrier | 1111, 1110 | none | 1000000 |
| B | S | silent | 1111, 1101 | none | 1000000 |

In `ignore` the source discards incoming READY records before verification.
In `alter` both relays flip the last signature bit of their READY
records before sending. Both faults must leave the entire exchange
in full format. Without injection, each eligible pair must activate
on its own first seed and a fresh source request must eventually
use every eligible consecutive direction starting from the source.
A baseline actor must never send or receive an IXC1 frame. No READY
should be emitted by a baseline actor.

Capture the READY channel separately. Account for all 146 bytes per
record in both traffic totals and device counters. Exclude issuer bytes
from the comparison and report them separately. Verify signatures and
exact frame expansion offline. Compare every observed encoding with
the recorded activation order and upstream encoding. Captures on
different sockets can wake in different orders. Use per-port FIFO order
and the signed seed binding, never infer transmission latency from the
order of tap wakeups. The C decoder sees only expanded BCP frames.

One operator and one machine. Real-time Linux observations do not test
public networks, physical hardware, external code or live finality.

### First large attempt and repeat procedure

On 2026-12-18 at revision `7e5715bd7617ad8f01b77c5377def41182b4495f`,
all 36 short exchanges completed. In the first large attempt (A,
R in Go, carrier, 1111), the Go sender reported `UNKNOWN` on a
receipt from R. R was still active and later hit the fixture deadline.
The controller stopped with a missing R result. No new trial started.
The original success-only archive was empty, so the exact cause cannot
be identified. This attempt is excluded from successful measurements.

Hypothesis for the repeat. A retry sent before the first receipt is
processed can cause a second valid completion for an already retired
request. Reproduce that sequence under an explicit test clock. Require
the first completion exactly once, rejection of the second, replay
rejection on resubmission and no further application progress.
A reproduced error code alone does not establish historical causality.

Repeat the four large assignments with unchanged actor binaries, timing,
resource limits and assertions. On failure also preserve any available
tap files before stopping the container. Never count an incomplete tap
as a passing run. Do not promote UNKNOWN to a successful receipt.

## Measured on 2026-12-18

The separate [original timer test](https://github.com/relcom-technologies/ipvx-research/blob/09d02c6d3c17649893dd726335da319e80ba4857/experiments/interop-001/goreceiver/lab_late_test.go)
reproduced UNKNOWN on a **second** fresh receipt at a fixed 1,000 ms
timeout. The same receipt replayed again failed the sequence check.
The stream advanced once. This demonstrates a possible sequence. The
first large attempt remains unexplained. The hypothesis and repeat
procedure were recorded at `09d02c6d3c17649893dd726335da319e80ba4857`.
The four large transfers completed on repeat.

In the 32 short transfers without injection, 12 used compact records.
The rest kept full frames. The baseline-only exchanges each consumed
324,068 bytes. Upgrading all actors brought this to 186,020 bytes from
A and 184,220 from B. Each of the four injected cases used 325,820
bytes including twelve READY frames. None sent a compact record.
Baseline participants never received a compact frame. READY frames
could reach their interfaces but had no matching actor socket.

The following link totals include the data and receipt paths, routing,
handshakes, retries, the held probe and all READY frames. The full
comparison is computed by expanding precisely the same trace and
removing READY. It is 35,291,658 bytes for each large trial.
Each also used 18 issuer frames on separate links. Time uses
the sender's clock from activation to completion.

| Source | Support | READY frames | IXC1 frames | Link bytes | Reduction | Elapsed s | Recovery s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 1111 | 12 | 31,225 | 16,558,410 | 53.08% | 23.876 | 1.027 |
| B | 1111 | 12 | 31,228 | 16,556,610 | 53.09% | 26.553 | 1.011 |
| A | 1110 | 8 | 15,636 | 25,911,226 | 26.58% | 27.119 | 0.973 |
| B | 1101 | 10 | 15,589 | 25,939,718 | 26.50% | 22.876 | 1.021 |

With 1110 the sender switched to a full-only relay. With 1101 the
sender started on a full-only relay and gained compression after
failover and session renewal. The number of initial full frames varies
with delivery of READY. Each encoding decision used the sender's own
reported activation position. Public replay checks its consistency
with the captured packets. Scheduling inside an actor is not
independently observable.

Across 40 completed exchanges Python and Go replayed 136,584 BCP or
IXC1 frames, 282 READY frames (41,172 bytes) and 720 issuer frames.
The 94,870 compact records each restored 600 bytes. Twelve deliberately
altered signatures failed verification and six valid responses were
ignored by the test sender. The recovery interval from R's final
decision to all eight receipts ranged from 0.955005 to 1.040201 s.
The original timer starts before R stops. The C decoder and Linux
counter checks passed. Both endpoint signatures bind the same digest.
This review cannot decrypt the stream or independently confirm storage.

## Follow-up correction for late completions

All 40 successful captures above predate this change. The Go lab sender
now retains the request binding and final result digest after releasing
the send slot, as required for duplicate completions in the
[BCP proposal](../../docs/proposals/bcp-0.2/README.md). A message ID
can select a candidate only. Current peer, session, signature, request
hash, decryption, authorization and replay checks still apply. A fresh
matching completion consumes its hop sequence and adds no send credit.
A different final result gives MESSAGE_CONFLICT. An absent request
still gives UNKNOWN.

The [regression test](../interop-001/goreceiver/lab_late_test.go)
repeats the two deliveries, keeps another request pending, finishes
385 bytes and checks that a later completion cannot trigger another
probe. It also checks a conflicting result, wrong request hash,
unknown request, replay and withdrawn policy. This uses a controlled
clock and local actors. [STACK-008](../stack-008/README.md) later tested
a delayed response on isolated full-frame Ethernet with a real timer.
The earlier failed transfer remains unexplained.

## Offline verification

Use Python 3.13 with [locked packages](../../bcp/requirements.lock)
and Go 1.26. The [Python reviewer](verify_ready.py) rechecks full
admission, application commitments, interface counters, control
signatures, the activation log and withdrawal. The [Go tests](../interop-001/goreceiver/lab_negotiated_test.go)
check expansion, signed records, directions, current paths and the
issuer transcript. Both readers share authorship.

All 36 short captures are in Git. For each large trial Git contains
the report, READY capture and issuer history. By default Python checks
the large reports, control digest, issuer and endpoint signatures.
Go checks their issuer history. Full data replay and READY binding to
the seeds require the separate large capture archive. Extract it to an
empty directory. Export `IPVX_READY_CAPTURES` as the absolute path of
its `evidence` folder before running these commands.

```sh
python3 -B -m unittest discover -s experiments/compact-004 -v
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernet(Negotiated|LateCompletion)$' -count=1 -v ./...)
if test -n "${IPVX_READY_CAPTURES:-}"; then
  for trial in "$IPVX_READY_CAPTURES"/*-1000000; do
    python3 -I -B experiments/compact-004/verify_ready.py "$trial" || exit 1
  done
fi
```

## Repeating a trial

Use the [STACK-006 isolated test](../stack-006/README.md#repeat-the-isolated-test)
build and restrictions with the following changes. Extract actor and
supervisor sources from `7e5715bd7617ad8f01b77c5377def41182b4495f`.
In the same disposable image, include a second binary named
`/usr/local/bin/legacy` with the same permissions, built from the
baseline revision above with the identical Go 1.26.4 build command.
Use Linux ARM64. Check both SHA-256 values before running.

| Installed binary | SHA-256 |
| --- | --- |
| stacklab | `36daac86fd0a3b55a9fe4c74f4150265e4c4fe45d45223e18f37e4ce10a7f36a` |
| legacy | `07fd978f7ad0eddfc0bde92b1dac92cfe54030738e6a08df8ff94526cc26e0a4` |

The report lists both installed binaries. The support mask and
language assignments determine the program started per slot. In
particular, the 0000 trial runs only baseline programs. Add the
following files to the STACK-006 input tar.

```text
experiments/stack-007/window_peer.py
experiments/stack-007/window.py
experiments/compact-002/expand.py
experiments/compact-003/negotiate.py
experiments/compact-004/participant.py
experiments/compact-004/legacy.py
experiments/compact-004/observe_ready.py
experiments/compact-004/lab.py
```

Use the following command inside that container for the A, R, 1110
example. The six arguments are source, Go relay, R fault, support,
additional fault and byte count. Preserve all four files on success,
including the 24-byte empty READY capture on the all-baseline path.
Keep any available tap files on failure and stop before another run.

```sh
timeout 90 /opt/lab/bin/python -I -B experiments/compact-004/lab.py A R carrier 1110 none 1000000 > report.json
tar cf - report.json transfer.pcap boot.pcap ready.pcap
```

A successful replay does not establish a general upgrade path.
Both baseline and upgraded actors belong to this laboratory.
Real devices, adverse timing, arbitrary loss, isolation on a shared
physical segment and discovery of unrelated experimental protocols
remain untested.
