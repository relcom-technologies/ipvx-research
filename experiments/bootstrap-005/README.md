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
