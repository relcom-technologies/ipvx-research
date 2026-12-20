# Checking the origin of local session events

## Procedure fixed before replay

Use the [two-port exercise](link-exercise.md) measured at
`9f470cd4c9cfc5c3484bfa69df186913a6e1dee1`. The [additional supplier task](checked-exercise.md)
adds public registrations and time. Supply all 41 trials in the same order,
including both local devices per trial. Preserve the 3,989 observed
decisions. Exclude all five copied controls. Require 3,444 unique public
keys, exactly 136 boots and 3,853 Ethernet events. Reproduce the original
task's observation bytes and answer prefix before accepting the export.
The exporter must verify the original histories, including missed inputs
and the deferred presentations. It must not supply a decision, transcript
match flag or reference implementation to the participant.

Have Python and Go reconstruct the synthetic registry from public data.
Each checks each direction against only the corresponding local history.
Check public signatures, port binding, handshake transcript, fixed checkpoint,
validity at processing time, membership and path policy before presenting
the event to the controller. Check even delayed and stale inputs.
Record any missing information instead of borrowing the other device's
history. A retained public transcript may establish origin, never an
installed session. Count the signatures, all 36 delayed replies and the
26 session mismatches separately. Require all output rows to match the
previous exercise. Never adjust a decision to make the layers agree.

Check on separate offline copies that a changed signature and an
inconsistent local port stop processing. Require that a changed task
identifier cannot be mistaken for an answer to the original exercise.
Preserve any failures and record the revised hypothesis before repeating.
Keep all sources and answers local to the test. This is a replay observer,
not a new wire protocol, a production acceptance API or a test of resource
budgets. The emulator results for the earlier controller exclude the
additional work. One project operator runs all readers.
