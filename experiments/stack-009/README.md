# STACK-009 · Timed route renewal during variable traffic

This tests the same five-second
local route cache that stopped a [STACK-008](../stack-008/README.md)
transfer before the first fixed-size renewal. The endpoint sending
the file also initiates renewal while the application is idle.
This is a candidate full-frame lab behavior. BCP 0.2 is unchanged.

## Procedure for the two-path lab recorded before measurement

Keep the closed command pipes, four Linux processes, synthetic issuer,
test keys, two relays, resource limits and autonomous failover rules
of [STACK-007](../stack-007/README.md). Use monotonic time only for the
local renewal timer. Never reset a route lifetime for a local send.
Continue to require fresh signed announcements, a live authenticated
session, a permitted path and the current policy on each use.

1. At activation set a deadline 1,500 ms ahead. When due, stop adding
   **new** requests. Existing requests keep their own retry timers.
   At an empty send window, send one fresh signed route per available
   relay. The other endpoint validates the complete set of routes and
   advertises its own fresh signed paths back. Relays extend the
   advertisements normally. Resume after checking all responses. Record
   the phase, confirmed chunk count, start and finish in milliseconds.
   Set the next deadline 1,500 ms after completion. No catch-up bursts.
   Require completion within 350 ms of the deadline or fail the trial.
   One lost response can stop this experiment. No authority is extended.
2. Independently of that policy the test application offers data in
   bursts. Close the application window after the first k−24 chunks
   (k is half the chunk count rounded down). Pause for 5,400 ms after
   all those chunks are confirmed. Keep the route timer running.
   Resume and lose the same eight requests at R as in STACK-007.
   Require overlap with prior requests and full recovery over S within
   two seconds. A timer that comes due while awaiting those receipts
   may drain directly into the signed checkpoint transition.
3. Discard all old sessions and routes at the checkpoint change.
   Restart the timer on receipt of the verified replacement route.
   In this phase pause again after confirming eight more chunks.
   Resume after 5,400 ms and finish the transfer. Each application
   pause must include at least three successful renewals with zero
   new chunks. Reject further traffic after signed withdrawal.
4. Allow 40 renewal rounds across the two phases within the existing
   60-second run. Require eight additional signed route frames for each
   pre-failure round and four for each post-transition round. Base
   counts excluding timed rounds are 307 or 31,299 data-link frames
   and 18 issuer frames. Check every hop sequence, signature, nonce,
   renewal position, loss, signed endpoint digest and interface counter.
   Require no kernel drops. A tap records observation time. Independent
   direction queues need not be observed in send order.

A is Go and B is Python. Run the following trials in order. The other
relay always runs the other language. A carrier failure lowers the R
links after exit. Silent failure leaves the links up.

| Sender | Go relay | R failure | Bytes |
|---|---|---|---:|
| A | R | carrier | 8193 |
| B | S | silent | 8193 |
| A | S | silent | 8193 |
| B | R | carrier | 8193 |
| A | R | carrier | 1000000 |
| B | S | silent | 1000000 |

Stop at the first failed trial. Keep incomplete traces separate and
document the failure and revised hypothesis before repeating.
Include a controlled-clock expiry check without refresh. This is a
one-operator test of route liveness, independent of registry finality.
It does not establish a general peering or congestion policy.

The first controlled-clock test expected an eight-slot burst immediately
after eight acknowledgements. The existing additive growth thresholds
are 1, 3, 6 and 10. The corrected test requires four slots at this
point and checks that renewal itself supplies no additional credit.
The eight-request requirement still applies later at R's exit.

## Recorded series, 2026-12-18 UTC

Source and plan at `ddc63ebd645791cc5a3cbaa1f4c7914f7780223e`.
Linux ARM64, Go 1.26.4, one 384 MiB container with one CPU at a time.
The first two trials had finished when the operator session was
interrupted. Their original archives were checked again before
continuing with the third. No trial was repeated or discarded.

Times below start at activation except for **recovery**, measured
from R's last decision to confirmation of all eight requests at the
source. **Gaps** are the intervals between adjacent outgoing DATA
frames at each planned pause, measured by the tap. **Late** is the
maximum time from the scheduled renewal deadline to validation of
all responses in that round. Counts exclude 18 issuer frames per run.

| Trial | Rounds before / after new state | Gaps (s) | Late (ms) | Recovery (s) | Complete (s) | Frames |
|---|---:|---|---:|---:|---:|---:|
| [A R carrier 8193](evidence/a-r-carrier-8193/report.json) | 3 / 3 | 5.423562, 5.411823 | 11 | 1.019402 | 12.010225 | 343 |
| [B S silent 8193](evidence/b-s-silent-8193/report.json) | 3 / 3 | 5.411722, 5.405987 | 10 | 1.003948 | 12.031617 | 343 |
| [A S silent 8193](evidence/a-s-silent-8193/report.json) | 3 / 3 | 5.405960, 5.410474 | 12 | 1.044243 | 12.028406 | 343 |
| [B R carrier 8193](evidence/b-r-carrier-8193/report.json) | 3 / 3 | 5.405303, 5.405125 | 13 | 1.040863 | 11.958044 | 343 |
| [A R carrier 1000000](evidence/a-r-carrier-1000000/report.json) | 7 / 9 | 5.413757, 5.408720 | 56 | 1.032115 | 27.563688 | 31391 |
| [B S silent 1000000](evidence/b-s-silent-1000000/report.json) | 10 / 7 | 5.412757, 5.407510 | 61 | 1.022150 | 28.414443 | 31407 |

Both offline readers checked 64,170 data-link frames and 108 issuer
frames. All twelve pauses crossed the original route lifetime. Signed
routes were refreshed during each pause. Each run recovered four lost
requests and four lost receipts without duplicate application delivery.
The destination signed the expected digest. The final withdrawal stopped
the queued probe at S and left the sender without an authorized route.

This demonstrates renewal during these stalls and bursts. The earlier
failure in STACK-008 remains in the record. The workloads differ and
the experiment does not identify a unique cause or an optimal timer.
The peers rely on ordered lab links, a single outstanding renewal and
fresh signed advertisements. No new request identifier was introduced
on the wire. A stalled send window can delay renewal. A lost, delayed
or unsolicited advertisement on live links, simultaneous renewal by
both endpoints, clock discontinuity and failure during renewal itself
need separate tests. The 350 ms limit is a trial criterion. It never allows an
expired route or withdrawn policy. One author, one operator, synthetic
time origin and test registry. No external finality or physical router.

## Portable timer examples

[timer-cases.json](timer-cases.json) contains 12 independent examples
with 49 ordered steps. The expected decisions are public. This is a
scheduling exercise for a new implementation, separate from the scored
interoperability inputs. It does not require keys, a registry or clocks
outside the device. Run every case from a new first-phase state with
two established paths, no outstanding renewal and a first deadline of
1500 ms. No steps or automatic timer firings occur between rows.

- `idle` starts with eight chunks confirmed, four free slots and a
  5400 ms pause that began at time zero. `empty` starts before any
  DATA, one free slot and no pause. The first DATA times out after
  1000 ms. No application receipts arrive during these examples.
- At monotonic `ms`, `poll` runs the send and renewal scheduler once.
  `R` or `S` delivers one fresh, already verified reverse advertisement
  for that path. Collect each path once per round. An unsolicited partial
  set prevents starting a round. A second return on the same path or
  a complete unsolicited set stops the exercise. A single path cannot
  represent two peers. A partial set never resets the deadline.
- Compare `result` and the absolute `due` in ms immediately after the event.
  Keep the last deadline on failure. Process equal timestamps in file
  order. The grace interval includes its final millisecond.

| Result | Observable effect |
|---|---|
| WAIT | Poll emits nothing, no renewal outstanding |
| ROUTES | Send one new announcement via each relay, no DATA |
| PENDING | Await a missing path before continuing, no new output |
| PARTIAL | One unsolicited path recorded, no renewal started |
| RESET | All responses verified, next deadline set from this step |
| DATA | Emit the first application request |
| RETRY | Retransmit that same request, grant no new slot |
| RESUME | Release exactly four new requests after the pause |
| STOP | Terminate the case, emit nothing further |

The Python test injects verified route decisions. Go generates signed
advertisements and passes them through the selected relay. Its initial
test fixture activated only the source and hit TIME_UNTRUSTED when
other clocks crossed their four-second setup limit. Activating all
four clocks fixed the fixture. The time checks and examples are
unchanged. Both implementations matched all 49 steps. These examples
do not establish robustness to lost updates on actual links.

## Offline review

From the repository root with the BCP Python dependencies installed,
run the following without network access.

```sh
python3 -B -m unittest discover -s experiments/stack-009 -v
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run 'TestEthernet(TimedReplay|TimerExamples|Renew)' -count=1 -v ./...)
```

Git contains all six reports, all issuer captures and the four short
transfer captures. For the long runs the default Python check verifies
the issuer, reports, timer arithmetic and signed endpoint claims. Go
checks issuer history only for those runs. Full replay needs the
separate capture directory. Its two subdirectories must have the trial
names below and contain the original report, boot.pcap and transfer.pcap.
The committed reports pin both long transfer digests. Check the report
copies first. The tap clocks and host reports are local observations.

```sh
set -eu
: "${IPVX_TIMED_CAPTURES:?absolute path to the unpacked evidence directory}"
for trial in a-r-carrier-1000000 b-s-silent-1000000; do
  cmp "experiments/stack-009/evidence/$trial/report.json" "$IPVX_TIMED_CAPTURES/$trial/report.json"
  python3 -I -B experiments/stack-009/verify_timed.py "$IPVX_TIMED_CAPTURES/$trial"
done
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernetTimedReplay$' -count=1 -v ./...)
```

## Repeating an isolated trial

Use Bash in a disposable, disconnected lab. Build the image first from
the tested source. The build needs package downloads. The run
does not use external networking, host mounts or a wallet. Use a new
output directory for every series. The example runs the first row.
For each subsequent row use lower-case sender, Go relay and fault labels
and the exact size from the table. Preserve a failed archive before
diagnosis. Fresh keys, signatures and observation times will differ.

```bash
set -euo pipefail
set -C
out=$(mktemp -d)
build=$(mktemp -d)
source_tree=$(mktemp -d)
git archive ddc63ebd645791cc5a3cbaa1f4c7914f7780223e | tar xf - -C "$source_tree"
cd "$source_tree"
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags stacklab -o "$build/stacklab" .
)
printf '%s  %s\n' a000e3ef274887ea3f11c300ed8a3d5e89fc0c65a1e2b51455907c1f744b590d "$build/stacklab" | shasum -a 256 -c -
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$build"
cat experiments/stack-002/ethernet.Dockerfile > "$build/Dockerfile"
printf '\nCOPY --chmod=0555 stacklab /usr/local/bin/stacklab\n' >> "$build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$build")
src=a
relay=r
fault=carrier
size=8193
label="$src-$relay-$fault-$size"
printf 'Capture archive %s\n' "$out/$label.tar"
COPYFILE_DISABLE=1 tar -cf - \
 bcp/__init__.py bcp/build.py bcp/core.py bcp/journal.py bcp/state.py bcp/wire.py \
 runners/bcp02/routes.py experiments/bootstrap-001/bootstrap.py \
 experiments/route-001/select_path.py experiments/stream-001/transfer.py \
 experiments/compact-001/compact.py experiments/name-001/names.py \
 experiments/name-001/vectors.py experiments/name-001/model.py \
 experiments/stack-001/{network,peer,exercise}.py experiments/stack-002/{links,actor,ethernet,record}.py \
 experiments/bootstrap-002/{link_record,boot_links,boot_actor,native_lab}.py \
 experiments/stack-005/{mixed,launch}.py experiments/stack-004/{autonomous,live}.py \
 experiments/stack-006/{duplex,endpoint}.py experiments/stack-007/{window_peer,window}.py \
 experiments/stack-009/{timed_peer,timed}.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
 -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; if timeout 90 /opt/lab/bin/python -I -B experiments/stack-009/timed.py "$1" "$2" "$3" "$4" > report.json; then tar cf - report.json transfer.pcap boot.pcap; else set --; for capture in transfer.pcap boot.pcap; do if test -f "$capture"; then set -- "$@" "$capture"; fi; done; if test "$#" -gt 0; then tar cf - "$@"; fi; exit 1; fi' lab "$src" "$relay" "$fault" "$size" > "$out/$label.tar"
```
