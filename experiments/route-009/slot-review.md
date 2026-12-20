# IPvX ROUTE-009 · Offline endpoint answer review 1

Use only after preserving the first answer, compiler or runtime version,
source revision and limitations. A new implementer receives exercise.zip
only. Do not execute a supplier's program. Compare a regular data file
with a maximum of 205,840 bytes. Verify the archive and SHA256SUMS.txt.
An exact answer includes the final LF.

```sh
cmp expected.txt ../first.txt
```

This comparison has no network or library dependency. The expected
answer is 1,718 lines and 12,060 decisions, with 282 SEND records.
Its SHA-256 is
`6ce98c0af20030b7470d14728556be06a43ca72b2b344b94643dd5846ea06eed`.
The corresponding exercise input SHA-256 is
`dddf4c6dddb6c366a2ec5d049d72431f1862e5b7805513a6175795e4379aceb0`.

Each input line starts with origin and deadline. Token one in the
corresponding output line describes the first time and operation pair,
token two the second pair, and so on. If a comparison fails, preserve
both files and report the first differing line and token. Keep that
observation when testing a later change.

A match establishes agreement on these local decisions and the bytes
released by a start. The inputs supply clock, policy and route outcomes.
Actual authentication, route discovery, concurrency, receipt handling,
network delivery and operator independence require separate evidence.
