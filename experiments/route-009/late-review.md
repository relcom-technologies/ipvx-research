# ROUTE-009 delayed reply review

This is trusted project code. Read START.md for the Python 3.13 environment,
dependency installation and private local handling of synthetic evidence.
Use the separate DELAY.md instructions for the participant controller.
The schedule changes only the delivery time of one ordinary frame. The
queue writes schema `IPvX/ROUTE-009/delay/1` and returns a completion
receipt. It does not evaluate the result.

## Data-only review

From this package root run the command below with a directory containing
exactly 18 data files from one placement. Keep that directory outside the
trusted package. No installer, keys or programs from a contributor enter
this check. Use a fresh private output path for the report.

```sh
python3 -I -B experiments/route-009/late_review.py --placement /absolute/path/to/placement
```

Require exit 0 and a single JSON object. Compare the SHA-256 values under
`evidence` to the saved controller receipts. A passing placement covers
18 delayed replies, 108 complete exchanges and 1,512 distinct public keys.
Use new keys for every trial. A second implementation may repeat this
procedure with the node assignments exchanged. Keep the results separate.

The reviewer verifies the delayed frame at its arrival time, correlates
both attempts and checks route choices, readiness and forwarding against
a new local Python run and the fixed normalized histories. It reads
regular data files. No worker runs during replay. Public evidence does
not prove internal state, process replacement, physical delivery,
authorship or independence. Control timings are simulated.

For the project recordings only, a parent folder contains two directories
named `javascript-7` and `javascript-13`. Review both and verify all
36 original file digests with the following command.

```sh
python3 -I -B experiments/route-009/late_review.py /absolute/path/to/recordings --recorded
```
