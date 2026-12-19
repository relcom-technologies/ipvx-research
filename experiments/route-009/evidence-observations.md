# Signed C observer observations

## First comparisons on 2026-12-19

At `419ed729744bd2bd704014eb714606758d4f36f5` the host prefix controls passed.
The native and three emulated outputs each matched all 3,989 reviewed
records including both ports after every decision. The unchanged helper
path for the earlier 4,040-row task reproduced every byte of the three
answers and every field of the earlier emulation report, including code
and linked image digests. The [first measurements](evidence-results.json)
exclude all copied controls.

## First paired run and revised prediction

At `64e8fcf0bd4fa1a63290f8d370a2f4c1eea6db7d` the C and Python checks
both refused 3,853 altered signatures, 3,623 port changes and 230 altered
source addresses on outbound HELLO. All original C answer bytes still
matched. The subsequent comparison of the native counter reports failed
at byte 71. It stopped the command before the incomplete-input tests.
The first counts are retained in [this record](evidence-first-pairs.json).

The host counted 4,066 SHA-256 calls in the combined run and 3,345 in
the original run. The signature count stayed at 10,113. The extra 721
calls equal the 380 CHALLENGE and 341 CONFIRM copies with a changed
signature. The C reply check hashes the transcript to check the session
identifier before it verifies the signature. A wrong MAC or port fails
before that work. The counter included the extra calls on edited copies.

Keep both results and all acceptance conditions. Measure callback counts
around each pair and report them separately. Predict exactly 721 extra
hashes and zero extra successful verifications. Require the original
counters to match the first run byte for byte after this separation.
Keep the observer, events, edits, decisions and signatures unchanged.
Run the pending input failure checks separately.
