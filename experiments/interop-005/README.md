# INTEROP-005 · Recovery across lost delivery receipts

## Exercise for an equipment team

Implement the [BOOTSTRAP-006 local port contract](../bootstrap-006/README.md#local-contract)
with the [INTEROP-004 decisions](../interop-004/README.md#ordered-decision-procedure).
Use only public test bytes on a disposable device or test harness.
Keep any real keys, persistent settings and production ports separate.
This is an offline comparison with no network endpoint and no service
operated by Relcom.

The [input](cases.json) SHA-256 including the final LF is
`68cea2a357de6a943b041836b50476c0c3274a41e5fe1e09ccbc263eec9da0d2`.
The top-level object contains a list called `cases`. Each integer ID
from 1 through 24 starts **new** storage. The nested `seed.id` names
the source INTEROP-004 fixture and may repeat. Never use it to select
a previous run's storage. Provision the exact local bytes, slot and
commissioning time given in `seed`.

Run each array in `sessions` in order. Within a session, issue one
command at a time in the given order and record its reply. The next
session uses a new process and the same persistent storage. Discard
volatile state. The very first command is the only commissioning
request. The 24 histories cover four slots with six histories each.
There are 68 sessions, 44 replacements and 256 commands.

**The stop field is a local test hook.** Never implement remote
shutdown based on an incoming message. An empty value requests the
ordinary JSON reply. For the last command of a session with stop set
to `before` or `after`, end only the disposable worker at the stated
boundary and return no reply from that worker. The harness must observe
the exit and record an object containing only `exit` with integer 73
(before commit) or 74 (after commit, before reply). A simulator may
model the same boundary. Report the method used. These interruption
markers are distinct from a normal denial or a timed-out process.

## Submission

Return one JSON object with `request_sha256` for the unmodified input
and `answers` in case order. Each answer has exactly `id` and `sessions`.
Mirror the nested array lengths. Each observation is either an exit
object or the five-field local response, including empty strings and
the integer sequence. There are 240 ordinary responses and 16 exit
objects. Record the first output and its digest, implementation
revision, compiler and actual restart method before comparison.

A receipt contains the original decision and no head. A direct probe
compares the specified sequence and tail at the receiver. These cases
test the **receiver**, including probes from a diagnostic harness.
A deployed application must go through the separate source check.
The local exercise cannot establish that a device prevents all direct
access to an older checkpoint.

## Reviewer commands

Use standard Python 3.13 for the data-only comparator. The unit of
scoring is a whole history. The first different session and command
are numbered from one. A missing command or wrong field type invalidates
the submission. Never execute another team's programs during scoring.

```sh
python3 -I -S -B experiments/interop-005/check_recovery.py recovery-answer.json
```

The local reproduction requires macOS or Linux and the dependencies
from [BOOTSTRAP-005](../bootstrap-005/README.md#reproduction).
The generator uses the public INTEROP-004 inputs. Expected decision
paths are specified in advance in the reviewer checkout. Both local
worker response files are written before grading.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/interop-005
python3 -I -S -B "$lab/prepare.py" "$out/matrix"
cmp "$lab/cases.json" "$out/matrix/cases.json"
cmp "$lab/oracle.json" "$out/matrix/oracle.json"
python3 -I -B "$lab/replay.py" "$out/answers"
for worker in python go; do
  cmp "$out/answers/$worker.json" "$lab/oracle.json"
done
```

## Local results

On 2026-12-19 UTC the two reference workers processed the
[fixed matrix and expected paths](https://github.com/relcom-technologies/ipvx-research/tree/9285f6db468c2df8c2e9f7ae3e1480448255a689/experiments/interop-005)
on macOS ARM64. Each matched all 24 histories. The two canonical response
files were byte-identical to the review key, SHA-256
`217793dda645bde0b328e327e33779eacfe4efe158eedfdad4e919dc74c74691`.
Both programs share authorship and a laboratory operator. Independent
implementation, physical failure and production forwarding remain open.
