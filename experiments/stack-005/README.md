# STACK-005 · Go and Python across native Ethernet links

Local interoperability experiment. [INTEROP-001](../interop-001/goreceiver/README.md)
previously exchanged frames through pipes with public test secrets and existing
sessions. Here each actor makes its own keys and receives only pinned test
witnesses, scheduling commands and traffic from its three inherited ports.
The actors have no fixture outbox, sessions, name records or keys at startup.
The controller sees a device fingerprint before issuer enrollment and only
public data, status, queue tickets and endpoint statements during the run.

## Plan

Use the [BOOTSTRAP-002](../bootstrap-002/README.md) four-device profile
and its fixed local topology. A runs Go, B runs Python. Use one relay of
each language. R is the primary, S the fallback. Run all four combinations
of sender (A or B) and Go relay (R or S) at 8,193 bytes. Then transfer
1,000,000 bytes in each direction with the Go relay at S for A and
at R for B. All sessions, link nonces, identities, witness keys and HPKE
material start fresh per trial. Use one Linux container per trial and no
external network, address or route on the eight virtual Ethernet links.

1. Enroll each actor over its dedicated link, check the signed height-1
   state and the two name proofs, then establish four fresh sessions with
   HELLO, CHALLENGE and CONFIRM. Exchange eight signed announcements.
2. Transfer the [STREAM-001](../stream-001/README.md) test pattern
   (byte i modulo 251) over the cheaper R path. Permit at most eight
   outstanding requests. Stop R after delivery of chunk 36 or 3,908
   respectively, before its receipt is sent. Lower R's links and notify
   the two endpoints. Require the lost request to be retried after one
   simulated second through S with the same message and a new packet ID.
3. Require a single duplicate and 65 or 7,813 unique chunks, as many
   COMPLETED receipts and matching endpoint signatures over the object
   digest. Keep a probe in the sender's queue, withdraw that connection
   at height 2 and require S to reject the old packet with POLICY_DENIED
   and the sender to refuse a fresh route with NO_AUTHORIZED_ROUTE.
4. Retain the report, enrollment and data captures. Require 15 issuer
   frames, 283 or 31,275 data-link frames, no drops, matching per-port
   counters, successful C decoding, signature validation and offline replay.
   Impose a 300 s wall timeout and a maximum 4,000 ms synthetic clock
   advance. A failed trial stops the series for diagnosis.

One test supervisor supplies the four witness keys and all initial device
authorizations. It controls time, the send schedule and link-down notification.
This test cannot establish independent authorship, administration, consensus,
automatic failure detection or real-time route freshness. A signed digest
is an endpoint statement. The public verifier cannot decrypt the payload.
This is separate from NET-001-L and the IPvX 1.0 acceptance test.

## Local reproduction

Use a disposable local Linux arm64 Docker engine, Go 1.26, Python 3.13 and
the pinned Python packages for offline replay. Run from the repository root.
Image assembly uses the [existing recipe](../stack-002/ethernet.Dockerfile)
and its package repositories. The trial itself has no IP underlay. No
host network, host mounts, production credentials or external machines
are involved. Do not attach this laboratory actor to a live interface.

```sh
set -eC
set -o pipefail
out=$(mktemp -d)
build=$(mktemp -d)
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags stacklab -o "$build/stacklab" .
)
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$build"
cat experiments/stack-002/ethernet.Dockerfile > "$build/Dockerfile"
printf '\nCOPY --chmod=0555 stacklab /usr/local/bin/stacklab\n' >> "$build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$build")
src=A
relay=R
size=8193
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
  experiments/stack-005/mixed.py experiments/stack-005/launch.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
  --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
  -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; timeout 300 /opt/lab/bin/python -I -B experiments/stack-005/mixed.py "$1" "$2" "$3" > report.json; tar cf - report.json transfer.pcap boot.pcap' lab "$src" "$relay" "$size" > "$out/$src-$relay-$size.tar"
```

Use a new archive for each trial. Check the pipeline status and inspect
the three output names before extracting into a new directory. No privileged
runtime is required for replay or the automated PR checks.

## Initial outcome and repeat plan

The four short trials at `88a3394ec23977d35262c1643d865d270f702052`
passed both capture checks. The first large pair produced matching
endpoint digests and complete BCP frame sequences. Full replay passed
for B as sender and **failed** for A with Go at S. The latter data capture
(`52afc5914b08e40cc4508d27e282ae660c01091243a6efdb8ef83a9af5a43bc9`)
has all 31,275 frames but record 9,672 is 3,404 µs earlier than 9,671.
The host wall clock supplied each timestamp. Its cause of reversal was
not established. The first pair is retained separately.

Before repeating both million-byte transfers, change only how this
controller obtains the PCAP times. Anchor both captures to one initial
wall clock reading plus elapsed monotonic time. Keep all raw timestamps,
the original strict ordering test, stream limits and the Go binary.
The protocol's synthetic clock remains separate.
