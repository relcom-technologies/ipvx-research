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

## First result and revised prediction

On module `a7b9490f4837fd4db2b8788b1760dff0044f570db0894d820d545ae624d5bfdd`
built from `a4941186d43f960ab8e64f8a89f39e8c03ddf127`, controls at
`4bec723f205b158dcb3b9b273687ac68c0d05e6e` produced 16 successful
handshakes and 32 terminal results. All 16 authentic elapsed replies
reached the reader's time refusal (diagnostic 204). All 16 changed
copies reached the signature refusal (206). The [first output](active-clock-first.json)
has SHA-256 `2be1d5a984c6ad0954abdc2b428a24fbe5591283c9bcdfa6947d9f429d981416`.
The port stopped after these refusals. This reporting difference
does not demonstrate an old session being installed.

Before repeating, map a reply signature error to AUTH_FAILED. Map
the local lifetime refusal to superseded only after the fixed absolute
expiry is checked, the clock is in range, the reply is authenticated
and its predecessor is known. Keep other unexpected errors terminal.
The clock and control debit advance. Neither refusal changes the
observer, the current slot or the original send time. The passive
reader must keep stopping on invalid public evidence.

Predict 16 installations, 16 superseded replies, 16 authentication
refusals and no terminal results. For every refusal require the same
target instance to finish a fresh handshake at the next eligible
timer. When the original initiator already sent CONFIRM, restart only
that initiator with its existing test keys. Compare readiness, probes
and idle state before the new send. Use the same input timings and
fresh registrations for each case. Then rerun the omission and delay
schedules with this build.
