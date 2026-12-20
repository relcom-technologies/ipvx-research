# ROUTE-009 · Two paths and a missing confirmation

Use a separate directory for each package. Check each published
archive hash and its internal SHA256SUMS.txt. Prepare Python 3.13
with the packages in bcp/requirements.lock in advance. The trial
uses no external service. No licence, membership or operational
permission is granted by this exercise.

## Queue

Finish the router implementation using only the exercise materials.
Use your own local controller to connect four separate processes to
the queue according to the exercise's START.md. The queue reads JSON
lines and never starts a supplier program. Here is one example of a
queue command, with the first primary and first backup assignment.

```sh
python3 -IB experiments/route-009/path_queue.py 0 0 data capture.json
```

Record your revision, build and first outcomes, including the OS
observation of termination for the assigned child in stop modes.
Keep private keys local. Send only the public recording and digest
to a reviewer.

## Review

Using a trusted copy of the reviewer, supply the saved record as
data. Do not execute other parties' programs. Use an input folder
outside the reviewer tree.

```sh
python3 -IB experiments/route-009/path_review.py ../queue/capture.json
```

Check exit status zero and compare the reported evidence digest with
the one from the queue. The reader checks the public roster, signed
records, times, path selection and continuity of encrypted data.
The model represents a send with no corresponding delivery as receive
time -1. The reader verifies the final hop signature independently of
delivery. The schedule, timestamps, roster and omission are fixture
inputs. The file cannot prove that a particular process ran, stopped
or decrypted a packet. Keep the controller and application observations
separate. Fresh trials have distinct raw hashes.

## Project comparison series

The supplied project baseline is for comparison after implementations
are frozen. For a fresh project run, pass its rotation (0, 1 or 2)
and the directory with 108 public files and measured.json. The
original project series predates the local choice observations.
Use `first` for that exact set of files. To replay all three archived
series together, use the parent of `first`, `one` and `two`.

```sh
python3 -IB experiments/route-009/path_verify.py all ../recordings
```

This checks unique test keys across trials, normalized histories,
the local claims in the summary against the published comparison
and eight control copies of public data per series. Only the live
observers can establish the local claims. For a vendor's own cases
use the single-record procedure above.

## Project comparison after the hold

The separate continuation experiment sends a further block after
the two-second timer. It compares normal selection, the candidate
rule and a transient omission followed by fresh advertisements.
Use `python3 -IB experiments/route-009/return_review.py FILE` for one
record or `python3 -IB experiments/route-009/return_verify.py first ../recordings/after`
for the 18 archived cases. Use `repeat` for a new project run.
The capture can verify which route actually carried the next
transmission. It cannot prove the process status or unpublished
local decisions. The experiment is separate from the four-router
supplier assignment.
