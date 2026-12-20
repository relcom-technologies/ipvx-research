# STREAM-022 · Replaying the outage

## Read the records without a lab

Use Python 3.13 with [the pinned dependencies](../../bcp/requirements.lock)
and Go 1.26. Run these commands in the repository root. The offline checks
do not create interfaces, signal a live process, or use a registry service.

```sh
set -eu
df -h /
lab=experiments/stream-022
work=$(mktemp -d)
export TMPDIR="$work" GOCACHE="$work/go-cache"
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
trap 'go clean -cache && rm -rf -- "$work"' EXIT
python3 -I -B -Werror::ResourceWarning -m unittest discover -s "$lab" -p 'test_*.py'
python3 -I -B "$lab/verify22.py" "$lab/evidence"
python3 -I -B "$lab/verify22.py" --unpack "$lab/evidence" "$work/cases"
(
  cd experiments/interop-001/goreceiver
  IPVX_STREAM22="$work/cases" go test -tags stacklab -count=1 -run '^TestStreamTwentyTwo' -v .
)
```

[Python](verify22.py) rebuilds the summary, including the archive digests.
For one trial give the source, size and mode explicitly.

```sh
python3 -I -B experiments/stream-022/verify22.py \
  experiments/stream-022/evidence/1-706561-prefix7.tar.xz 1 706561 prefix7
```

The [Go reader](../interop-001/goreceiver/stream_twenty_two_test.go)
uses the original records after bounded unpacking. Require twelve cases.
It checks control frames, signed events, tap gaps, local renewals and the
sender's group offsets and deadlines in interrupted trials. It performs
no IXO3 decryption or IXB2 payload replay. Both readers belong to the same
project. Neither can recover the unrecorded portion of a large file.

## What differs from STREAM-021

Apply the [shared record checks](../stream-021/replay.md) with the
following changes. The twelve filenames and 60-member archive layout
are unchanged. The experiment schemas use `STREAM-022`. The participant
signature input starts with the ASCII bytes of `IPvX/STREAM-022/report`
and a zero byte, then the canonical report without its signature.
The route refresh nonce still uses STREAM-021.

1. Check the [setup](run22.py). On a control the `outage` field in
   `control.json` must be null. On a fault, require two distinct PIDs.
   Match the worker to the signed launch event at node 7. Check that the
   leader is distinct from every recorded worker. Require both observed
   wait results to be −9. The supervisor verified the actual private
   process group before sending one signal. Its report is local evidence.
2. The worker's final activity precedes the [signed hold](participant22.py).
   Bound the hold by `armed_us`, then `signal_us`, `leader_us` and
   `worker_us` in order. All times are elapsed microseconds on the same
   clock. Set `run.killed_us` to the second wait observation. It must
   precede the sender's one-second retry deadline. The order of the waits
   does not establish which process exited first.
3. Check all 42 signatures. Only node 7 in a fault may have a truncated
   journal. Require a final `held` and no subsequent event. Match every
   control transmission to its exact passive observation. Each peer's
   receive history must be a prefix of that link's transmit history.
   Unmatched frames are permitted only on the two incoming links at the
   cut, starting in the hold round. Validate their signatures against
   the frozen state without advancing its journal. In each complete
   post-cut round require one observation from node 4 and one from node
   13, with no corresponding receive events at 7.
4. Reconstruct the renewals separately on each side. Check expiry
   against each sample and group. Sum the lengths of alternate groups
   whose start is at or beyond the **latest** expiry of any primary
   permission. The first retry can predate that expiry. Compute
   `wait_to_ack_us` from the second wait to acceptance of the first
   replacement reply. Include the whole group, starting with the
   original attempt, in `retry_complete_us`.

## New local measurements

Read the [plan](plan.md) and [interruption record](attempts.md).
Use the isolated ARM64 [build procedure](../stream-021/replay.md#repeating-the-local-experiment)
through the Go build, once. Run only on a disposable lab using
[capture22.sh](capture22.sh). Never invoke the supervisor on a host.
The script checks the Linux ARM64 Go 1.26.4 worker hash, creates
one disposable container and keeps the archive outside it. Use a
fresh output directory for the series. Preserve a failed attempt
before any retry.

```sh
lab=experiments/stream-022
for total in 706561 1000000000; do
  for mode in control prefix7 ackgroup; do
    for source in 1 2; do
      df -h /
      bash "$lab/capture22.sh" "$image" "$out" "$source" "$total" "$mode"
      python3 -I -B "$lab/verify22.py" "$out/$source-$total-$mode.tar.xz" "$source" "$total" "$mode"
    done
  done
done
```

Compare counts and time bounds with the predictions. Signatures, PID
numbers, capture hashes and elapsed times vary between runs. Clean up
dedicated build artifacts after verified records have been retained.
