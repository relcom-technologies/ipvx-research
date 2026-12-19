# STREAM-009 · Renewal after a signed local revision

A controller that has verified both IXO3 receipts must still decide
whether it may renew either route after a policy change. This experiment
uses one serialized controller and public synthetic registry state.
It exercises permission decisions **before** sending a grant to a worker.

## Procedure and result

The [plan](plan.md) was fixed at `bc84a6913bcb4ac05e87de3f62ca76ae0a8d0b83`.
The [measurement](measure.py) ran at
`580cd550343381218c42841e9fb7addc0f4cbda2` on 2026-12-19. Both sources
produced the following results in [six fresh openings](results.jsonl).
Repeating the matrix produced byte-identical aggregate rows. The
time and network are simulated.

| Signed revision 2 | BCP DATA per lane | BCP ACK per lane | Old grants still usable | Fresh grants | Refusals | BCP frames per case |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| keep both rights | allowed | allowed | 0 | 2 | 0 | 376 |
| withdraw DATA | denied | allowed | 0 | 0 | 2 | 348 |
| withdraw ACK | allowed | denied | 0 | 0 | 2 | 348 |

Each case began with two working grants. All twelve old grants became
unusable while their original deadlines were still in the future. The
two keep cases allowed four new grants. Both lanes refused renewal in
each of the four withdrawal cases, eight refusals overall. No denied
renewal emitted an advertisement. The six cases used 2,144 BCP frames.

The `rights` array lists primary DATA and ACK followed by alternate
DATA and ACK. Separate probes checked each opening and bulk size and
asked the BCP route selector for the pinned path. A single direction
can remain authorized in BCP. A bidirectional file transfer needs
both, so the file controller refuses the whole transfer on either
withdrawal.

## What the controller checks

The [controller](revision.py) reuses the [IXO3 exchange](../stream-006/opening.md),
[STREAM-007 preparation](../stream-007/native.py) and the [IXR4 signed
projection](../stream-004/policy.py). The source, both ordered IXO3
contexts and the original packet checkpoint remain fixed. The controller
verifies the successor on a temporary gate and checks the signed record
against the reconstructed synthetic registry. Only then does it install
the latest state on all 42 local BCP cores. It checks consistency before
and after renewal and associates the resulting deadline with the current
revision and lane.

The [tests](test_revision.py) cover an inconsistent signed projection,
swapped contexts, a missing or stale core, an interrupted renewal,
replay and expiry. During development the controller once accepted an
expired grant after the logical clock moved back by one microsecond.
It now remembers the latest checked time even without incoming traffic.
The regression case checks refusal after that rollback.

## Reproduce

Use Python 3.13 and the [BCP dependencies](../../bcp/requirements.lock).
Run from the repository root without a network or elevated privileges.

```sh
set -eu
lab=experiments/stream-009
python3 -I -B -m unittest discover -s "$lab" -v
out=$(mktemp -d)
python3 -I -B "$lab/measure.py" > "$out/results.jsonl"
cmp "$lab/results.jsonl" "$out/results.jsonl"
```

This controller has the complete synthetic view and runs one operation at
a time. A signed projection cannot by itself prove a public registry's
state. The experiment contains no bulk workers, in-flight packets,
external registry, finality wait or latency measurement. The next
experiment needs a held DATA or ACK frame, an explicit post-update
refusal and a matching permitted release at the same transfer position.
An outstanding sender wait alone cannot demonstrate withdrawal.
