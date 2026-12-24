# STACK-013 · Observe the relay queue on isolated Ethernet

## Question

[STACK-012](../stack-012/README.md) counted writes into memory. Does
the same relay with an actual send call on a **virtual** interface
withhold the correct frames on a receiving interface? Can the destination
still decrypt a permitted packet following loss of an installation receipt?

## Procedure recorded before measurement

Use one disposable Linux ARM64 container at a time, no external network,
no host mount, read-only root, 1 CPU, 384 MiB of memory, 48 processes and
a 96 MiB temporary volume. Allow only NET_ADMIN and NET_RAW to set up
the four private veth pairs from [STACK-002](../stack-002/README.md).
Check that they have no IPv4 or IPv6 addresses and there are no routes.
Only A to S and S to B carry traffic. R's links remain idle. Pass
prebound Ethernet descriptors to a child that drops its effective,
permitted and inheritable capabilities before running the trials.
Give no Ethernet descriptors to either decision process. Check the
links again and remove them before reporting success.

A, S and B share one Python process and one operator. One separate
process holds the [BOOTSTRAP-006](../bootstrap-006/README.md) port
journal. Test Python first, then Go. Each case begins with a fresh
source, port and sessions. Use the same public D2 keys, clock, issuer
and [INTEROP-004](../interop-004/cases.json) histories 32 and 36 as
STACK-012. Installation of D2 for the packet fixture is separate from
the port decision. Forward only full BCP DATA from A through S to B.

1. Establish both sessions at T + 1, with T = 2000000009. S issues
   HELLO to A and then B. Each endpoint challenges S and receives
   CONFIRM. B announces a route to S, which advertises it to A.
   Send all eight setup frames over the two links. Setup is outside
   the DATA gate. No receipt packets follow a DATA delivery in this test.
2. Run the seven original cases in order, then two isolated deadline
   controls. Use the corrected [relay gate](../stack-012/gate.py).
   Keep source exclusion through the ordinary receive path and through
   the call to send. Test contention from a second open handle in both.
   A separate receiving socket and a capture socket must each observe
   the exact sent bytes. Verify every delivery at B, including decrypted
   content. On a refusal, require no destination write and no residual
   queue. For conflict, repeat the discarded ticket after recovery and
   again after another port restart.
3. Save a classic Ethernet PCAP per case with capture time from the host.
   These timestamps are independent of synthetic protocol time. Require
   all taps and receiving sockets empty at each case boundary and match
   packet and byte totals to both ends of all four veth pairs. Require
   zero kernel drops. Cross-check with the existing C decoder and
   independent Python and Go replay code. These checks share authorship.

| Case | DATA inputs at S | DATA outputs at B | Required outcome |
|---|---:|---:|---|
| install-before | 2 | 1 | No forwarding pending receiver recovery after exit 73. A fresh input passes after redelivery. |
| install-after | 2 | 1 | Same with exit 74 after commit and before ACK. |
| conflict-before | 5 | 1 | Only the first input passes. Discard the second ticket and refuse three more inputs across exit 73 and recovery. |
| conflict-after | 5 | 1 | Same after exit 74. |
| same-head | 2 | 1 | Advance the source sequence while keeping D2. Drop the old ticket and forward only the second input. |
| missing | 2 | 0 | Lose the source file after admission. Neither input passes. |
| expired | 2 | 0 | Advance to T + 1801 before checking the queued output and the second input. |
| limit | 1 | 1 | Send at the inclusive signed DATA deadline of T + 61. |
| late | 1 | 0 | Refuse at T + 62 even though D2 is current. |

There should be 72 setup frames, 22 DATA inputs and six DATA outputs
per port language. The first DATA in each case is issued at T + 1.
The extra three refusal inputs after each conflict and the new packet
after a same-head update are issued at T + 2. In the expired case
create the second input at T + 1 before moving the clock. Stop at
the first unexpected result, retain the available evidence and record
a revised hypothesis before retrying.

This establishes neither physical link behaviour nor isolation between
different operators. It cannot establish network-wide revocation timing,
support for a later registry height, power-loss safety, or a new EtherType.
No public network, production credential or live registry is involved.

## Measurements on 2026-12-19 UTC

The [procedure](https://github.com/relcom-technologies/ipvx-research/tree/bfdb6f6a1e1eac1c606b3e0bbff1eb5c71d03414/experiments/stack-013)
preceded the [test code](https://github.com/relcom-technologies/ipvx-research/tree/5b2891144a8c95edb340836174ff8fb2c74a592b/experiments/stack-013).
Both first runs completed on local Docker Desktop for Linux ARM64.
The measured Go port binary SHA-256 was
`7d36675510bfe4e63e1d69b8fecfad9a92c52b4360fcee41ea6848c39ec23ce1`.
The [Python](evidence/python/report.json) and [Go](evidence/go/report.json)
labels identify the **port worker**. Both used the same Python relay,
endpoints and source. The raw captures sit beside the reports.

| Total over nine cases | Python port | Go port |
|---|---:|---:|
| Setup frames | 72 | 72 |
| DATA observed at S | 22 | 22 |
| DATA admitted to BCP | 12 | 12 |
| DATA received and decrypted at B | 6 | 6 |
| Ethernet bytes at B for these six frames | 6,162 | 6,162 |
| All captured Ethernet bytes | 56,764 | 56,764 |
| Kernel drops on the eight virtual interfaces | 0 | 0 |

All six admitted-but-unsent frames per worker were absent from the B
tap. The receiver got the second input after both installation failures.
After a conflict it saw only the first input, including in the case
where the decision process exited before saving the conflict. The limit
case reached B and the late case produced no DATA at B. Interface
counters, taps and the C decoder agreed. Python verified each encrypted
test input using B's public fixture decryption material and validated
every successful forwarding pair. Go separately checked the signed
frames, identities, paths, lifetimes and forwarding pairs and rejected
altered signatures and replays.

Capture times order observations on the host. Protocol deadlines and
interruptions are determined by the synthetic clock and process logs.
A missing packet in a capture alone cannot establish *why* it was
absent. There is no measured wall-clock cutover bound.

## Offline verification

Use Python 3.13 with the project dependencies and a local Go toolchain
as in [STACK-012](../stack-012/README.md#reproduction). From the root:

```sh
set -eu
lab=experiments/stack-013
python3 -B -m unittest discover -s "$lab" -v
for worker in python go; do
  python3 -I -B "$lab/verify_gate.py" "$lab/evidence/$worker" "$worker"
done
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernetGateReplay$' -count=1 ./...)
```

[Verification](verify_gate.py) compares received bytes, the original
decisions and counts, PCAP digests, expected interface deltas and C
decoder counts. The [recorded-data test](test_gate_capture.py) pins
the observed Go binary. For a fresh build compare that build's digest
with its own report, since a different toolchain can change the binary.

## Reproduction on a disposable local Docker engine

Build before running, using a local platform supported by Docker and Go.
The commands below target Linux ARM64. Building requires the pinned
dependencies of [STACK-002](../stack-002/ethernet.Dockerfile). The
[capture runner](capture.sh) uses no external network or host volumes.
Run only in a local test environment. Keep the output directory on
failure and inspect the first stopped case before repeating anything.

```bash
set -euo pipefail
out=$(mktemp -d)
lab=experiments/stack-013
mkdir "$out/build"
b="$out/build"
(cd experiments/name-001 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOPROXY=off GOTOOLCHAIN=local go test -c -buildvcs=false -trimpath -tags portlab -o "$b/portlab" .)
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/{ipvx.c,ipvx.h,capture.c} bcp/requirements.lock | tar xf - -C "$b"
cat experiments/stack-002/ethernet.Dockerfile > "$b/Dockerfile"
printf '\nCOPY --chmod=0555 portlab /usr/local/bin/portlab\n' >> "$b/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$b")
for worker in python go; do
  bash "$lab/capture.sh" "$image" "$out" "$worker"
  mkdir "$out/$worker"
  tar xf "$out/$worker.tar" -C "$out/$worker"
  python3 -I -B "$lab/verify_gate.py" "$out/$worker" "$worker"
done
shasum -a 256 "$b/portlab"
```

Fresh sessions and timestamps change each capture digest. The Go test
reads the committed captures. For new input, use a separate disposable
checkout with the two newly produced sets at the same relative paths.
