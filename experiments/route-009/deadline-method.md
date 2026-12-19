# ROUTE-009 · Local lifetime of a pending reply

## Scope fixed before checking the change

Apply the existing [port deadline](port-notes.md#recovery-and-deadlines)
to the active Go transit experiment. The [signed C observer](evidence-method.md)
and the Go observer read local time in microseconds. The Go transit
queue at `319b54db8413c85e69c3f3e11f2861c88261906f` instead stores whole
milliseconds for the shared STACK handshake. Subtracting rounded times
cannot represent the exact five-second rule. This is a unit mismatch
identified from the code. No conclusion about a previous delivery follows.

Track the send time of the current attempt in microseconds on the same
port. Check it after authentication and ordinary admission and before
any installation. Keep signature errors, mismatched attempts, the credit
charge and all existing absolute expiry checks distinct. A time refusal
must produce no frame and preserve both ports and the pending attempt.
Another send replaces that attempt and starts a fresh interval. The
older STACK profile, endpoints and independent observers are unchanged.

Use only the in-memory builder, fresh synthetic public registrations and
a simulated monotonic clock. For both CHALLENGE and CONFIRM check ages
4,999,999, 5,000,000, 5,000,001 and 5,001,000 microseconds. Use start
times aligned to a millisecond and displaced by 1, 500 and 999
microseconds. Expect 16 admissions and 16 EXPIRED refusals. Check that
an invalid signature still fails authentication. Check that a later
attempt succeeds after an expiry, including a replacement on a link
that already has a session. Retain the normal control credit debit.
Repeat the existing supersession and mixed queue tests and cross-build
the Linux worker. Preserve first failures before a repeat.

Keep historical binaries and recordings identified by source and digest.
Build the old worker from the pinned revision and compare its digest
with the recorded one. Report the new digest separately. No fresh
Ethernet measurement or changed interpretation of earlier records.

## Clarification before running the timer cases

The prediction above calls an elapsed attempt EXPIRED. The public
[port output contract](port-exercise.md#events-and-replies) reserves
`reject` for specific refusals and identifies an authenticated reply
outside the current attempt as `superseded`. The JavaScript port
already reports that result after local expiry. Use this existing
disposition and an empty code for the 16 elapsed attempts. Do not add a
new public result. A bad signature still yields `reject` with
`AUTH_FAILED`. The timing, state and credit criteria are unchanged.
