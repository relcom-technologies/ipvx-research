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

## Adapter build before the repeat

The control-only build at `e6b962a6c0e3cd61c15faa385f5732bb5bca8bbb`
stopped under Clang with `-Werror,-Wunused-variable` for `control_hashes`.
No input was processed in that command. The prefix-only binary never
prints totals. Limit the variable to the two builds that print them.
Keep the warnings fatal and the same per-pair count assertions. Expect
all three variants to compile, then check the predictions above.

The four separate host input checks on the first adapter already passed.
A modified task, premature end, a changed final signature and an extra
byte each yielded failure with empty standard output.

## Separated counters and archive replay

At `89502790278ebee4e825ef10987828202fb4dfd7` the three builds passed.
In the paired C run each changed reply added one SHA-256 call, with
zero successful verifications on copies. All other pairs added no
hashes. This accounts for exactly 721 additional hashes. The original
metrics again matched the host report byte for byte. The original
answer and the answer after both refusals matched the reviewer on all
3,989 rows. The extracted example reproduced these results in a fresh
directory and rejected all four incomplete or altered inputs.

| Kind | Original frames | Changed signature | Changed port | Changed source |
| --- | ---: | ---: | ---: | ---: |
| HELLO | 447 | 447 | 217 | 230 |
| CHALLENGE | 380 | 380 | 380 | 0 |
| CONFIRM | 341 | 341 | 341 | 0 |
| ROUTE | 1,373 | 1,373 | 1,373 | 0 |
| DATA | 656 | 656 | 656 | 0 |
| RECEIPT | 656 | 656 | 656 | 0 |

All 7,706 edits failed at public verification in each of C and Python.
The C harness compared the entire observer and output before and after
each failure. Python compared the two evidence maps and successful
signature count. Only the native C and Python runs include the pairs.
The emulators ran the original records. No failed copies were sent.

The native host used Apple Clang 21.0.0, macOS ARM64 and OpenSSL 4.1.1.
Cross builds used Clang 22.1.8, the linker in ziglang 0.14.1, Unicorn
2.1.4 and pyelftools 0.32. The emulator provider used cryptography
50.0.2 and hashlib. All digest counts here refer only to observer
calls. They exclude task identification and registry construction.
