# STREAM-020 · Reviewing the group experiment

## Work from the recorded files

Use the repository root and a Python 3.13 environment prepared from
[bcp/requirements.lock](../../bcp/requirements.lock). No network, Docker,
accounts or operator credentials are needed for replay. Review the
[planned totals](plan.md) before reading the observations.

```sh
set -eu
lab=experiments/stream-020
python3 -I -B -Werror::ResourceWarning -m unittest discover -s "$lab" -p 'test_*.py'
python3 -I -B "$lab/verify20.py" "$lab/evidence"
```

The [reader](verify20.py) takes the expected direction, length and
failure from the caller. It reproduces all 12 results in order and
compares them with [observed.json](evidence/observed.json), including
each archive's SHA-256. For one trial and its raw records use an empty
private directory.

```sh
set -eu
lab=experiments/stream-020
file="$lab/evidence/1-706561-ackgroup.tar.xz"
python3 -I -B "$lab/verify20.py" "$file" 1 706561 ackgroup
review=$(mktemp -d)
python3 -I -S -B "$lab/evidence20.py" "$file" "$review"
```

The [archive reader](evidence20.py) accepts one bounded XZ stream with
18 flat files. The supervisor's report names and hashes the other 17.
These records are measurements from a single lab. A coordinating party
could supply a consistent but invented record. The public fixture
material is unsuitable for a production deployment.

- Follow the [STREAM-007 opening](../stream-007/replay.md) in
  `control.pcap` and `control.json`. Check the 52 sessions, both
  paths, the ordered IXO3 pair, the public object digest and the signed
  renewals before interpreting the samples.
- For each group read `groups` in the sender's JSON as path index,
  absolute start, exclusive end, start time, end of DATA submission,
  first ACK acceptance and last ACK acceptance. The last four fields
  use integer microseconds from the driver's monotonic origin. Path 0
  is primary. A failed group has two zero receipt times. Its repeat on
  path 1 starts at the same offset. Check the [timing](timing20.py)
  against both endpoint logs, relay 7's record and the driver's
  confirmation of process death. The records bound aggregate pacing.
  They do not timestamp each individual write.
- Follow the [ingress replay](trace20.py). At a given batch offset,
  produce the expected bytes with SHAKE256 over the 16-byte public seed
  and a four-byte big-endian offset, requesting up to 10,240 bytes.
  Verify the retained fragments, replies, sequence numbers and message
  authentication for every recorded hop. At each full short crossing,
  recompute the ordered stream digest. Reconstruct the short object,
  comparing repeated bytes in place. In a long trial, distinguish the
  selected 53,760 unique bytes from the full digest reported by the
  endpoints. Matching running digests across each pair of ports do not
  independently reproduce the missing bytes.
- Compare matching transmit and receive counts and lengths at all
  28 bulk ports. Add the BCP frames before comparing the 104 interface
  counters. Each bulk socket's Linux packet statistics must match its
  worker's reads and report no drops. A deliberate hold is a successful
  socket read. Check the loopback counters separately.

## New local experiment

Use a disposable local Linux arm64 Docker lab with sufficient memory
for the [fixed limits](plan.md). Building may need package downloads.
Stage only the five [image inputs](../route-003/README.md#reproduction-from-a-source-checkout).
The supervisor needs NET_ADMIN and NET_RAW only in the isolated
namespace. It creates private links and passes prebound descriptors
to the driver, which drops these capabilities before opening the
sessions. The supervisor retains a reference to each bulk socket to
read its kernel counters at completion. No host paths are mounted.
Never run the driver directly on a host.

```sh
set -eu
lab=experiments/stream-020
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
      bash "$lab/capture20.sh" "$image" "$out" "$source" "$total" "$mode"
      python3 -I -B "$lab/verify20.py" "$out/$source-$total-$mode.tar.xz" "$source" "$total" "$mode"
    done
  done
done
```

Stop at the first discrepancy and retain partial records. New runs
produce fresh sessions, timings and archive hashes. Compare their
traffic with the predeclared totals. Published timestamps are specific
to the original trials.
