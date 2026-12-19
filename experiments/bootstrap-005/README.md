# BOOTSTRAP-005 · Reopen a port after process loss

## Plan before measurement

Can two offline readers implement the [INTEROP-004](../interop-004/README.md)
restart contract with actual process replacement? Use the same signed
inputs and order. The lab tests local storage under one administrator.
It does not transfer a live stream or change OS trust settings. All
evidence and keys refer to an isolated test profile.

Use Python 3.13 with the pinned BCP dependencies, Go with its local
toolchain and a POSIX host supporting directory locks, rename and sync.
Work in fresh private directories on local disk. Start with Python and
then repeat with Go. Each worker receives only one commissioned input
without future events, then a line at a time through a pipe. It may
respond only after its local commit. The controller checks all input
and answer hashes. No wallet, public connection or registry is involved.

1. For each of 40 cases check the initial identity from the policy. Before
   each of the 92 designated steps send SIGKILL to the current child
   process, confirm its termination and start a different process with
   the same directory. Never provision again. Compare every code and
   head with the pinned 232 steps. The old process must have no further
   output when killed.
2. On slot 1 interrupt four actions at two boundaries apiece. The actions
   are saving a pending certificate, installing the successor, retaining
   a conflict after installation and advancing the clock floor on a
   rejected signature. Interrupt before commit with exit 73, or after
   commit but before the reply with exit 74. No stdout is allowed for
   the interrupted operation. Reopen without any new evidence and
   compare the exact result below. Use T from IXP4. Save the pending
   target at T, then install it at T + 1 for the conflict test.

| Interrupted action | Reopen at | Before commit | After commit |
|---|---|---|---|
| First certificate at T | T | WAIT_CERTIFICATE | WAIT_STATE |
| Matching state at T + 1 | T + 1 | WAIT_STATE | ACTIVE with D2 |
| Other signed target at T + 2 | T + 2 | ACTIVE with D2 | REJECT |
| Invalid signature at T + 5 | T + 4 | WAIT_STATE | REJECT |

3. Check separate directories for a missing journal, a zero-length
   journal, an altered slot, repeated commissioning and a second writer.
   Require STORAGE with an empty head. For the competing writer check
   the original process still works. A missing journal must stay missing.
   The controller moves only synthetic files in its own temporary directory.

Stop on the first unexpected result and retain the progress log. Keep
the source revision and record any revised hypothesis before repeating.
Treat a process exit as a process exit only. The results cannot establish
power-loss safety, durability against disk rollback, recovery from hostile
storage or independent operator control.

## Measurements on 2026-12-19 UTC

The [plan](https://github.com/relcom-technologies/ipvx-research/tree/52cd0c214658148068df03e40be136b0e0fc1839/experiments/bootstrap-005)
preceded the [measured implementation](https://github.com/relcom-technologies/ipvx-research/tree/9eaf0ee04ea93cbc94e2e0427d41cc1fddd5eed3/experiments/bootstrap-005).
The run used macOS ARM64, Python 3.13.1 and Go 1.26.4. The table counts
new processes after confirmed SIGKILL separately from interrupted writes.

| Reader and report | Histories | Steps matched | SIGKILL restarts | Interrupted writes | Storage refusals |
|---|---:|---:|---:|---:|---:|
| [Python with SQLite](evidence/python.json) | 40 | 232 | 92 | 8 | 5 |
| [Go with file replacement](evidence/go.json) | 40 | 232 | 92 | 8 | 5 |

Both canonical answer files matched the existing [INTEROP-004 answers](../interop-004/oracle.json)
byte for byte, SHA-256 `bb6a5360ce9c0797d6e3c9f2fc8098ea498e4948b2c7e67d23d3a30aef150650`.
The repository keeps one copy of those answers. See the [progress log](evidence/run.log)
for execution order. Each worker held an exclusive advisory directory
lock. The Python worker used SQLite with synchronous FULL. Its two exits
occur immediately before COMMIT or after the transaction completed.
Go synchronized a temporary file before its first exit point. For the
second it renamed the file to state.bin and synchronized the directory.
A pending file left by the first exit is never selected on restart.

**The commit boundary matters.** Killing the reader before it committed
a signed conflict left D2 available on reopen. Killing it after commit
and before reply left the port blocked. Receipt alone cannot ensure a
durable stop. A deployment needs a way to deliver unacknowledged
evidence again and block unsafe use while state may be missing. Neither
of these workers is wired into the live Ethernet loop. In particular
the Go actor from STACK-011 still retains its own state only in memory.

These tests use a trusted private working directory per device, local
storage and cooperating writers. The checksums detect accidental damage.
An intact older journal can pass them. Replacement of the entire storage
and clock, sudden power loss and a crash inside the filesystem operation
remain open. The Python and Go formats are local choices. Equipment
implementers need to reproduce the observable decisions only.

## Reproduction

Run from the root of the offline lab or repository on macOS or Linux
with the Python and Go dependencies installed. This command launches
temporary child processes and deliberately kills its own test workers.
Use an empty local temporary directory. The controller accepts a new
output path, creates state elsewhere in a private temporary directory,
removes that state on exit and writes only public results to the output
path. It runs both readers, even if a single answer file would suffice.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/bootstrap-005
python3 -I -B "$lab/exercise.py" "$out/results" > "$out/run.log"
cmp "$out/run.log" "$lab/evidence/run.log"
for worker in python go; do
  cmp "$out/results/$worker.json" "$lab/evidence/$worker.json"
  cmp "$out/results/$worker-answer.json" experiments/interop-004/oracle.json
  python3 -I -S -B experiments/interop-004/check_port.py "$out/results/$worker-answer.json"
done
```
