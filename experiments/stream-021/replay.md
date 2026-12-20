# STREAM-021 · Reproduction and fields

## Offline review

Work from the repository root with Python 3.13 and the local
[bcp/requirements.lock](../../bcp/requirements.lock) environment. Use
Go 1.26 for the additional reader. No Docker, credentials, RPC,
lab host or network access is required once dependencies are present.
Read [the plan](plan.md) and [the bulk
predictions](../stream-020/plan.md#order-and-checks) first.

```sh
set -eu
lab=experiments/stream-021
python3 -I -B -Werror::ResourceWarning -m unittest discover -s "$lab" -p 'test_*.py'
python3 -I -B "$lab/verify21.py" "$lab/evidence"
work=$(mktemp -d)
python3 -I -B "$lab/unpack21.py" "$lab/evidence" "$work/cases"
(
  cd experiments/interop-001/goreceiver
  export GOTOOLCHAIN=local GOPROXY=off GOWORK=off
  IPVX_STREAM21="$work/cases" go test -tags stacklab -count=1 -run '^TestStreamTwentyOne' -v .
)
```

[verify21.py](verify21.py) takes direction, size and failure from the
caller. It rebuilds and compares the entire [summary](evidence/observed.json).
For a single archive, including a new trial, pass the case explicitly.

```sh
python3 -I -B experiments/stream-021/verify21.py \
  experiments/stream-021/evidence/1-706561-ackgroup.tar.xz 1 706561 ackgroup
```

[unpack21.py](unpack21.py) checks archive hashes and uses the
[bounded reader](../stream-020/evidence20.py) with a 60-file allowlist.
It neither calls the Python protocol replay nor generates packet data.
The [Go reader](../interop-001/goreceiver/stream_twenty_one_test.go)
consumes the original signed logs, control frames and run metadata.
Without the environment variable its archive suite is skipped.
Check for twelve completed cases. The Python and Go readers share
the project fixture and an operator. Neither can prove how the
administrator actually ran the components.

## What to verify

1. Read the supervisor's `report.json`, the static `control.json`
   setup record and `run.json`. Check the 59 file hashes, 42 ready
   times before origin, and the final quiet interval. Only node 7
   gets the fault mode at setup. After launch the supervisor accepts
   completion messages from the endpoints and eventually sends STOP
   to all speakers. No BCP or bulk send uses this channel.
2. Check each `bcp-N.json` against the [ROUTE-003
   roster](../route-003/topology.py). Remove `signature`, encode
   the remaining JSON as sorted compact ASCII, prefix the bytes of
   `IPvX/STREAM-021/report` and one zero byte, then verify the
   Ed25519 signature. The lab signing material is public. Reproducing
   a signature does not establish membership in a live deployment.
3. Each event starts with microseconds since the common monotonic
   origin. Break ties by array order within that node. Each tx and
   rx identifies the adjacent peer and SHA-256 of an entire Ethernet
   frame. Match both sides with `control.pcap` in directed link order.
   For PCAP timestamps add elapsed time at the passive tap to the
   synthetic [epoch](../route-003/topology.py). The tap and the
   receiving speaker can read in either order. The tap cannot precede
   the sending speaker's tx event.
4. Replay the first 320 frames using [replay21.py](replay21.py).
   Check handshake transcripts, sessions, sequence counters, all
   signed suffixes, the two ranked paths, the encrypted opens and the
   ordered [IXO3 receipts](../stream-006/opening.md). Each choose
   records the zero-based path index and BCP kind 5 or 6. Only the
   Python audit recovers the endpoint plaintexts and bulk contexts
   for the [IXB2 replay](../stream-020/replay.md).
5. Each refresh uses one signed nonce per route, origin and round.
   Compute SHA-256 over `IPvX/STREAM-021/refresh` in ASCII, one zero
   byte, the 32-byte immutable IXO3 request hash, the round number
   as a big-endian uint64, then the path index and origin node as
   one byte each. Round `k` starts at `6_400_000 + k * 1_500_000`
   microseconds. The signed issue time is the epoch plus the whole
   elapsed seconds at round start. Each signed announcement expires
   30 seconds later. The local authorization has a shorter deadline.
   Check the ordered proofs and both traffic policies using
   [waves21.py](waves21.py). Require the correct local session,
   suffix and path, including every transit extension.
6. A grant contains the round number, path index and absolute expiry
   in microseconds. The issuing node must have seen both directions
   in that round. Each endpoint contributes one signed origin.
   The receiver and relays start in round 0. The source starts both
   lanes together in round 3 after its local file hash. Require a
   later grant to arrive strictly before the prior deadline. After
   the stop at node 7, later rounds must never renew path 0. Evidence
   can show issuance, worker lifetimes and sampled activity. It
   cannot timestamp the exact instruction that a child used to read
   each permission from its pipe.
7. For the fourteen `node-N.json` bulk reports follow the
   [STREAM-020 checks](../stream-020/replay.md#work-from-the-recorded-files).
   Require complete grant coverage across the route for group
   submission and every successful last ACK. For large interrupted
   trials count groups that started on the alternate after **all**
   primary grants expired. Distinguish this from the earlier retry
   after a one-second timeout. The large files were verified at run
   time. Each capture retains only 53,760 unique payload bytes per
   large object.

## Repeating the local experiment

Use the [fixed container scope](plan.md#setup) on a disposable Linux
ARM64 Docker lab. Building the image may require package access.
Review [the recorded preparation](attempts.md) before repeating the
experiment. The Python sender's startup budget permits the fixed
wait for round 3. Only the local supervisor creates the private
links, opens raw sockets and records the tap data. Never invoke
the participant or supervisor directly on a host.

```sh
set -eu
lab=experiments/stream-021
out=$(mktemp -d)
mkdir "$out/build"
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$out/build"
cp experiments/stack-002/ethernet.Dockerfile "$out/build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$out/build")
(
  cd experiments/stream-002
  export GOTOOLCHAIN=local GOWORK=off GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64
  go vet ./...
  go build -trimpath -buildvcs=false -o "$out/worker" .
)
for total in 706561 1000000000; do
  for mode in control prefix7 ackgroup; do
    for source in 1 2; do
      bash "$lab/capture21.sh" "$image" "$out" "$source" "$total" "$mode"
      python3 -I -B "$lab/verify21.py" "$out/$source-$total-$mode.tar.xz" "$source" "$total" "$mode"
    done
  done
done
```

Stop at the first discrepancy and retain partial records. New runs
produce fresh sessions, timings and archive hashes. Compare their
traffic with the predeclared totals. Published timestamps are specific
to the original trials.
