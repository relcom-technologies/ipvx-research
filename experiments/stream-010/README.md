# STREAM-010 · A signed change at a relay with a queued batch

In all 16 withdrawals the relay refused to release its queue while the
original deadline was still more than four seconds away. In all eight
matched controls the relay released the queue after renewal and the
receiver verified all 40,961 bytes. No case needed a second opening.
This measures one scheduled change in a local lab.

## What changed

[STREAM-009](../stream-009/README.md) checked controller decisions in
memory. Here the [same two-path opening](../stream-006/opening.md)
crossed 52 private Ethernet pairs in a Linux container with 42 BCP
identities. The controller used both seven-hop paths. Go and Python
exchanged file data through twelve Go relay processes. Fourteen
workers checked the signed IXR4 update. The holding relay kept either
eight DATA frames of batch three or its returning ACK. One operator
provided the synthetic registry, public test material and schedule.

The [24 cases](evidence/) follow the [predeclared order](plan.md).
The first letter is the sender (`a` for Go, `b` for Python). The next
field selects lane 0 or 1. The third identifies the held traffic. The
last gives the policy decision. For instance, [b-1-ack-data](evidence/b-1-ack-data/)
holds an ACK at node 27 and withdraws the right to send DATA on both
paths. Compare [b-1-ack-keep](evidence/b-1-ack-keep/) with that queue
at the same position while both rights are preserved.

## Measurements

Every worker reported a stale grant before either renewal decision.
Even a signed change preserving both rights invalidated revision 1.
The controller renewed both lanes in each of the eight controls.
All 32 attempts to renew a withdrawn lane stopped before advertisement.
Replaying the previous signed record restored no permission.

| Decision | Held | Cases | Sender confirmed | Receiver stored | Queue outcome |
| --- | --- | ---: | ---: | ---: | --- |
| Keep both rights | Either | 8 | 40,961 | 40,961 | Forwarded |
| Withdraw DATA or ACK | DATA | 8 | 20,480 | 20,480 | Discarded |
| Withdraw DATA or ACK | ACK | 8 | 20,480 | 30,720 | Discarded |

In the last row the receiver had written batch three before the update.
Its ACK never reached the sender. A withdrawal cannot undo previous
delivery. The driver reopened and compared the exact receiver file in
every case. No withdrawn transfer produced a final digest ACK.

The table reports minimum and maximum microseconds over eight runs per
row. The clock starts just before local signing. It includes the
controller's state change, scheduled notices and worker processing.
First denial is the first explicit refusal on a permission probe.
Queue decision is the holding worker's refusal event or its successful
release reply. The final column includes both sender probes under
withdrawal. They test permission while a batch is outstanding.

| Change | All workers observed | Last stale reply | Controller decided | First denial | Queue decision | Last challenge completed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Keep | 5,172–6,730 | 5,865–7,471 | 34,034–38,259 | — | 35,616–40,443 | 35,632–40,456 |
| Withdraw DATA | 3,672–3,969 | 4,378–4,724 | 4,531–4,877 | 4,555–4,900 | 5,322–5,669 | 5,450–5,764 |
| Withdraw ACK | 3,628–5,101 | 4,185–6,074 | 4,332–6,249 | 4,352–6,279 | 4,920–7,606 | 4,999–7,740 |

Every challenge completed inside 500,000 µs. At least 4,398,434 µs
remained on the original deadline after the last worker command.
The [recomputed totals](summary.py) match the plan across all trials.
There were 8,576 BCP frames and 5,180 worker frames, including 336
notices. Worker traffic accounted for 6,272,896 Ethernet bytes across
all directed hops. All 2,496 interface records reconciled. None
reported drops. All private links were removed.

The observation begins with local issuance. This experiment excludes
registry submission, finality and independent discovery of changes.
It schedules notice delivery before release. It cannot establish what
happens when forwarding races a change, a notice never arrives or
a sender retries on the wire. It tests a single operator and a shared
monotonic clock. The resulting times are specific to this lab.

## Reproduce the checks

Use Python 3.13 and the [pinned packages](../../bcp/requirements.lock).
Run from the root without a network or elevated permissions.

```sh
python3 -B -m unittest discover -s experiments/stream-010 -v
python3 -I -B experiments/stream-010/summary.py
python3 -I -B experiments/stream-010/audit10.py experiments/stream-010/evidence/b-1-ack-data 2 1 ack data
```

[Audit](audit10.py) derives both IXO3 contexts from the signed BCP
exchange, checks the receipts and renewals, then replays worker decisions
against the two signed policies. [Wire replay](../stream-004/check_wire.py)
consumes every recorded arrival, checks the hop and payload bytes and
reconstructs the receiver's file. It reconciles worker sends and receives
with both ends of all links. [Tests](test_queued_evidence.py) alter the records,
including the profile, grants, timing, file prefix and presence of a notice,
and recompute enclosing hashes before checking for rejection. The checks
assume honest clocks and instrumentation on this host.

## Repeat the isolated lab

The [plan](plan.md) was fixed at
`d07fb35b39f0fe5ec753d5f2d8420eb5b8b4d826`.
The measurements use `4e5c405a0fb6c4a86a7ad8c20720a224d4a80ee6`.
The image used the [STACK-002 Dockerfile](../stack-002/ethernet.Dockerfile)
and had local ID
`sha256:f533750cc0d9dff010e7a1cfe9a91a725dc08aacf18a6e0e9d66b4bac43dcba3`.
The base digest is pinned. Rebuilding with different Alpine packages can
change the local image ID. Linux Python was 3.12.16 with cryptography
50.0.2. The offline checks used Python 3.13.1 with the same package version.
Go 1.26.4 on Darwin ARM64 cross-compiled the Linux ARM64 worker.
Its SHA-256 was
`6c9edba5abcc44a31f10dfeb090672915ddb8c5ab8977f1a0b20af97f6779efc`.
The [Python worker](../stream-004/peer.py) had SHA-256
`5dcf8b1399d52f3bcec8a66244738ad57cd93ffef8a1eec7f7de853a1617b23e`.

Prepare the [minimal image context](../stack-002/README.md) and assign
the local Linux ARM64 image ID including the `sha256:` prefix to `IMAGE`.
Use a disposable lab supporting the isolation in the plan. Host-side
commands below assume Bash and a Python environment with the pinned
packages. The [capture script](../stream-004/capture.sh) sends only
selected files over stdin. No host directory is mounted. A failed
command stops the series. Preserve the output directory including any
partial archive.

```bash
set -euo pipefail
out=$(mktemp -d)
printf '%s\n' "$out"
(cd experiments/stream-002 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  GOTOOLCHAIN=local GOPROXY=off GOWORK=off go build -buildvcs=false -trimpath -o "$out/worker" .)
for src in 1 2; do
  who=a
  if test "$src" = 2; then who=b; fi
  for lane in 0 1; do
    for hold in data ack; do
      for mode in keep data ack; do
        base="$out/$who-$lane-$hold-$mode"
        bash experiments/stream-004/capture.sh "$IMAGE" "$out" "$src" "$lane" "$hold" "$mode" --ixo3
        python3 -I -S -B experiments/stream-002/unpack.py "$base-ixo3.tar" "$base"
        python3 -I -B experiments/stream-010/audit10.py "$base" "$src" "$lane" "$hold" "$mode"
      done
    done
  done
done
```
