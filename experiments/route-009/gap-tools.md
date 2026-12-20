# ROUTE-009 · Checking an application block during a route gap

Use a trusted copy of this reader. Extract it away from the recordings.
Verify SHA256SUMS.txt and install the dependencies in bcp/requirements.lock
with Python 3.13 before going offline. No account, secret, application
or router executable is needed. The reader opens bounded JSON files.
Do not run programs supplied with anyone's captures.

## Replay

From the reader directory, with recordings in a sibling directory,
run the following commands. Use the first two for individual captures.
The final command checks both series together using a shared key inventory.

```sh
lab=experiments/route-009
python3 -IB "$lab/gap_review.py" ../first/0-1-data-before.json
python3 -IB "$lab/gap_review.py" ../first/0-1-data-withdraw.json
python3 -IB "$lab/gap_series.py" original ../first
python3 -IB "$lab/gap_series.py" repeat ../second
python3 -IB "$lab/gap_series.py" compare ../first ../second
```

A complete directory contains local.json and 72 files named
ROTATION-BACKUP-MODE-CASE.json. Take the product of rotations 0, 1, 2,
backup indices 1, 2, modes data, receipt and cases before, equal,
after, cancel, withdraw, clock. The primary index is 1. Each trial
uses 42 new pairs of public keys.

## Expected observations

At 6,500,001 µs the application offers a 208-byte block after both
announcements expire. The path is renewed at 6,750,000. Only before
permits the block to start at that instant. Its deadline is 6,750,001.
In equal the deadline is the renewal time. In after it was a microsecond
earlier. The other cases apply same-tick cancellation, a simulated local
connection withdrawal or a local clock failure. The series includes 12
starts, 60 discards and 876 completed exchanges counting earlier traffic.

The signed frame check covers registration, sessions, paths, omitted
delivery and scheduled traffic. Public evidence alone cannot tell the
five kinds of silence apart. local.json contains controller declarations
about local outcomes, data and process state. The reader checks them
against the schedule and first observations. This cannot authenticate a
controller's statements, establish decrypted delivery or show independent
operation.

The original manifest is the SHA-256 digest of one line per recording,
sorted by filename, containing its lowercase SHA-256, two spaces, its
filename and LF. The local and normalized public digests are separate.
Repeat requires a different manifest and matching normalized observations.
A different manifest alone cannot establish that all keys changed across
series. Use compare to require 12,096 distinct public keys.
