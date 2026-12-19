# STACK-006 · Autonomous Go and Python failover

Experimental local test of the [IPvX roadmap](../../docs/ipvx-roadmap.md).
Use the eight isolated virtual Ethernet pairs, per-process key generation
and signed enrollment of [STACK-005](../stack-005/README.md). A runs Go
and B runs Python. Swap the Go and Python roles between the two relays.
R has the cheaper path. S is the alternate. There are four data links
and four enrollment links. The issuer, host and administration are shared.
No network finality, external author or operator is assumed.

## Plan before measurement

Use one disconnected Linux ARM64 container per trial. Use a read-only
root, no host mounts, no external network, no new privileges, default
seccomp, one CPU, 384 MiB memory, 48 processes, 96 MiB of non-executable
temporary space. Only the fixture sets up veth pairs and bound packet
sockets. Each actor drops all effective capabilities before key creation.
Require no IP address or route on these links. Stop within 90 seconds
and limit autonomous traffic to 60 seconds. Stop a series on an error
and retain the reason before changing or repeating it.

1. Complete registration, four sessions and eight advertisements. Sign
   the source manifest. Close every command pipe after a single activation
   carrying the common Linux monotonic origin and object size. Only status
   flows back through the pipes. Each process reads its own clock, frames
   and carrier. The epoch is artificial. No clock steps are injected.
2. Transfer the byte pattern i modulo 251 using authenticated DATA and
   COMPLETED receipts with up to eight 128-byte chunks outstanding.
   Every 512 completed chunks within each half, drain the window and
   reannounce both endpoints over all remaining relays. The source sends
   its origins first. The destination waits for all extended paths, then
   advertises back. Resume when all return announcements arrive. Retain
   the five-second local route lease. Each round uses eight frames in
   the first half and four in the second.
3. Drain before chunk 33 of 65 or 3,907 of 7,813 (one-based). Allow one
   outstanding request at that boundary. Exit R after validating its
   receipt, before forwarding it. Either take down its two links or leave
   them up silently. Do not notify the endpoints. Require carrier loss
   detection within 500 ms of observing exit when applicable. Otherwise
   the sender excludes R on its one-second receipt timeout. The receiver
   excludes R on the authenticated duplicate from S. Check the same message
   and request hash, fresh packet identity, one duplicate, no additional
   application delivery and a receipt via S within two seconds of R's last
   decision, before any new signed state.
4. At 4,224 or 500,096 confirmed bytes the source pauses itself. Either
   withdraw the forward right immediately or issue an unchanged successor,
   verify both names again, discard old sessions and routes, and establish
   two fresh sessions and routes through S. Preserve the stream. Complete
   the transfer, compare signed endpoint digests and queue a final probe
   at S before withdrawal. Require POLICY_DENIED at S and
   NO_AUTHORIZED_ROUTE at the source. No further forwarding is allowed.
5. Check full data and issuer captures, signatures, per-link ordering,
   counters, zero drops and C decoder acceptance. Expect 155 data-link
   and 15 issuer frames on early withdrawal, 294 and 18 on short completion,
   31,370 and 18 on long completion. Require the long run to exceed the
   initial five-second lease and verify all fourteen reannouncement rounds.

Run all sixteen combinations of source, Go relay, carrier or silent loss,
and refresh or withdrawal at 8,193 bytes. At 1,000,000 bytes complete
both directions with Go as R under carrier loss and Go as S under
silent loss. Do not infer independence, link speed or a universal
convergence bound from these observations.

## Results on 2026-12-18

All 20 trials at [fca69ff](https://github.com/relcom-technologies/ipvx-research/commit/fca69ff01efcf0f24464774ab1034064df7cc6be)
passed the local criteria. The [sixteen short trials](evidence) include
eight signed completions and eight early stops at a reported 4,224-byte
prefix. No completion statement was produced for an early stop. The
reported time from R's last decision to the first receipt via S was
1.004860–1.016066 s in the short trials. Across all ten carrier trials,
both endpoints detected the link change 3.002–9.461 ms after the
controller observed R exit. These intervals include the test's link change.

| Source | Go relay | Failure | Last R decision, s | Recovery, s | Final receipt, s |
| --- | --- | --- | ---: | ---: | ---: |
| [Go](evidence/a-r-carrier-refresh-1000000/report.json) | R | carrier | 6.609997 | 1.006815 | 17.796659 |
| [Go](evidence/a-s-silent-refresh-1000000/report.json) | S | silent | 12.604720 | 0.999278 | 20.813060 |
| [Python](evidence/b-r-carrier-refresh-1000000/report.json) | R | carrier | 6.610553 | 1.012077 | 17.214524 |
| [Python](evidence/b-s-silent-refresh-1000000/report.json) | S | silent | 10.798987 | 1.012807 | 17.838825 |

Times in the first and last time columns start at activation. The retry
timer uses whole milliseconds from the sender's first attempt. R stops
later, after receiving the response. The measured recovery interval can
therefore be shorter than one second. Each long transfer recorded 35,276,874
Ethernet bytes on the data links. Each used 14 rounds of fresh advertisements,
one new pair of S sessions and a single duplicate. Both endpoints signed
SHA-256 `2c030d49ec131bfbbb446ad21e7a2f12cdb4f2f4f3fda3ac709dd2e68a4646c7`.

Python and Go checked all 129,072 data-link and 336 issuer frames.
The C decoder and per-interface counters agreed with each live data capture.
The issuer still controls when new state reaches each device. The
supervisor still enrolls the peers and schedules initial handshakes.
The fault point is scripted and the sender drains its window for this
test. No hardware router, persistent reboot, independent operator or
blockchain finality was involved. The clock uses a common kernel and a
synthetic epoch. Timing, languages and refusal reasons are observations
of the fixture. The public transcript checks signatures and paths and
does not decrypt endpoint data or independently prove application storage.

## Review without networking

Use Python 3.13 with [the pinned packages](../../bcp/requirements.lock)
and Go 1.26. Run from the repository root. The [Python verifier](verify_duplex.py)
also checks endpoint signatures, expected stream commitments, application
counts, deadlines and interface totals. The [Go tests](../interop-001/goreceiver/lab_duplex_test.go)
reconstruct the signed states, sessions, sequence floors and two-hop traffic
by directed link. They validate link and packet signatures, receipt binding
and withdrawal at S. Neither program needs a vendor service or private key.

```sh
python3 -B -m unittest discover -s experiments/stack-006 -v
python3 -I -B experiments/stack-006/verify_duplex.py experiments/stack-006/evidence/b-s-silent-refresh-8193
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run TestEthernet -count=1 -v ./...)
```

All reports and issuer captures are in Git. Long data captures are separate.
Without them, the Python tests check long reports, signed statements and
issuer history only. Go checks their issuer histories. For complete replay,
set `IPVX_DUPLEX_CAPTURES` to the absolute path of the extracted archive's
`evidence` folder, export it, repeat the Go command above and run

```sh
for trial in "$IPVX_DUPLEX_CAPTURES"/*-1000000; do
  python3 -I -B experiments/stack-006/verify_duplex.py "$trial" || exit 1
done
```

## Repeat the isolated test

Use a fresh source extract of the measured revision, a disposable local
Linux ARM64 Docker engine and Go 1.26.4. The build obtains Alpine and
Python packages separately. The initial attempt to assemble an image with
networking disabled stopped at the compiler package installation, before
any trial. The normal image build succeeded. No study container has a
network uplink. Keep the actor confined to this fixture.

The following runs one short case in Bash. Select `A` or `B`, `R` or `S`,
`silent` or `carrier`, `refresh` or `withdraw`, and the size from the plan.
Keep a fresh output directory per run. Use the current review tools on
the resulting files. The Go verifier was extended after measurement,
so build the actor from the stated revision for byte reproduction.

```bash
set -eC
set -o pipefail
out=$(mktemp -d)
build=$(mktemp -d)
source_tree=$(mktemp -d)
git archive fca69ff01efcf0f24464774ab1034064df7cc6be | tar xf - -C "$source_tree"
cd "$source_tree"
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags stacklab -o "$build/stacklab" .
)
printf '%s  %s\n' 077f7110c2f10ec30e7de248c4f73ca20b935ff0730378ad244419fbe321043f "$build/stacklab" | shasum -a 256 -c -
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$build"
cat experiments/stack-002/ethernet.Dockerfile > "$build/Dockerfile"
printf '\nCOPY --chmod=0555 stacklab /usr/local/bin/stacklab\n' >> "$build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$build")
src=A
relay=R
fault=silent
change=refresh
size=8193
label="$src-$relay-$fault-$change-$size"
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
  experiments/stack-005/mixed.py experiments/stack-005/launch.py \
  experiments/stack-004/autonomous.py experiments/stack-004/live.py \
  experiments/stack-006/duplex.py experiments/stack-006/endpoint.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
  --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
  -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; timeout 90 /opt/lab/bin/python -I -B experiments/stack-006/duplex.py "$1" "$2" "$3" "$4" "$5" > report.json; tar cf - report.json transfer.pcap boot.pcap' lab "$src" "$relay" "$fault" "$change" "$size" > "$out/$label.tar"
printf 'Capture archive %s\n' "$out/$label.tar"
```
