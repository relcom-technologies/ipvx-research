# Active router · Reply clock and error reporting

## Before the first controls

The [active router](active.c) at
`a4941186d43f960ab8e64f8a89f39e8c03ddf127` stops on a nonzero
public evidence check unless handling a stale announcement. The
[passive reader](checked-exercise.md) requires this stop. The active
[port](port-exercise.md) additionally distinguishes a valid reply
outside the attempt from a signature failure. The first active
queue cases keep all presented replies inside five seconds.

Exercise the [same ages and offsets as Go](deadline-method.md) with
two local WebAssembly instances using fresh test keys in every case.
Shift initial boot to 100,000 microseconds before the first HELLO so
the first timer event is legal. Use only a fixed registry and event
input, with session expiry in the future. For the 16 elapsed cases
also present a separate run with only the final signature byte
changed. The two populations use different test keys. No network.

For CHALLENGE and CONFIRM at 4,999,999 and 5,000,000 microseconds
expect successful installation and retirement of the pending slot.
At 5,000,001 and 5,001,000 expect a live port with no output,
`superseded`, unchanged readiness, probes and pending status. Expect
`reject` and `AUTH_FAILED` for the separate 16 signature checks.
A process stop or missing observation is a failure, even if the
frame could not install a session. Preserve each first outcome by
kind, offset, age and variant. From code inspection the initial
module may stop on both elapsed and incorrect signature inputs.
Do not infer a rollback or delivery failure from this prediction.

If the active and passive contracts require different reporting,
retain the original observation and specify the distinction before
a correction. Leave the passive exercise, original image and
measurement records intact. Require the corrected image to repeat
all 15 omission and 54 delay cases with fresh registrations and to
match all normalized results. Keep results from the two builds
distinct. No comparison to an independent operator or live clock.
