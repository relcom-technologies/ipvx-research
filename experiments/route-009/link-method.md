# Two-port session transitions on recorded Ethernet frames

## Procedure before comparison

Use the recordings at `165c9153b016c8f524ca6ca5f75abc0e3f40d22a`.
The [previous device trial](device-exercise.md) measured individual
pending slots with preselected bindings. This trial asks whether a
freestanding implementation can derive both ports' state directly
from complete Ethernet bytes after upstream checks, including restart,
retry, forced silence, conditional route export and sequence changes.
The [new contract](link-exercise.md) was provided to the implementers
before comparison. The implementations share one operator.

Run offline. Preserve the existing recordings, authentication checks
and success criteria. Use all five ROUTE-008 loss cases, all twelve
Python ROUTE-009 delay cases and all twenty-four mixed delay cases.
Verify each complete source with its earlier reader. Bind each trial
to the digest of its original signed-history and capture inventory.
Require distinct registrations. Project the histories at 7 and 13
separately in local order, giving 82 two-port histories. Reset at each
recorded boot. Do not feed packets dropped while the child is absent,
or omitted before admission. Supply deferred frames only at resume.
An upstream HELLO budget refusal gives operation 4. A stale-session
ROUTE and a delayed handshake must be decided by the device itself.

Require all committed sends to match the local transition. Compare
control actions to the signed dispositions. Cover both ordinary and
short return proofs, the 36 superseded inputs and the crossed-HELLO
preference. Compare both ends of 7–13 at the end of every trial.
Verify four final DATA and RECEIPT events on that link in each
direction pair (one of each kind per direction), including the exact
session ID and final counters. Repeat already counted inputs as
separate local controls on copies, outside the measured histories.
Check refusals preserve both ports and that an upstream denial cannot
complete an attempt. Do not transmit any control.

Use a Python model plus checks against the existing signed actions
and original wire bytes. Compare the entire sequence of answer bytes
from host C99 and Go, then execute the same C99 transitions on emulated
ARMv7-M, RV32 and AArch64. Count operations, decisions, bytes of retained
controller state and linked code. Require equality at every event.
Keep supplier task, trusted reviewer and operator measurements separate.
A failure needs a recorded observation and revised hypothesis before
a repeat. Never change expected outputs merely to fit an implementation.

The caller supplies peer identity, signature, time, policy, budget
and transcript checks. No external code is run. This does not measure
cryptographic implementation cost, establish independence, validate a
live network or substitute for tests on actual devices.
