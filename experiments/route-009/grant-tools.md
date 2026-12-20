# ROUTE-009 · Checking signed exchanges across registry updates

Use a trusted copy of this reader. Install Python 3.13 and the dependencies
in bcp/requirements.lock before disconnecting. Verify SHA256SUMS.txt.
Extract the recordings separately. Do not execute anything supplied with
a capture. No router, EVM, Node.js, Go, RPC endpoint or account is required
for the replay.

## Mixed router series

Run from the root of the reader. Each series directory contains local.json
and 192 JSON recordings. Use original for the first archived series,
repeat for a new run, or compare to check the original and a repeat
together. The last mode also checks uniqueness across the two public
rosters. The individual recording command needs only one file.

```sh
lab=experiments/route-009
python3 -IB "$lab/grant_review.py" ../records/first/0-1-data-enroll-paired.json
python3 -IB "$lab/grant_series.py" original ../records/first
python3 -IB "$lab/grant_series.py" repeat ../records/second
python3 -IB "$lab/grant_series.py" compare ../records/first ../records/second
```

A filename combines rotation 0 to 2, backup 1 or 2, data or receipt,
the update and the policy (original or paired). Primary index 1 is fixed.
The update is one of same, advance, enroll, forward, reverse, owner,
edge or unused. In this series both grants cover every directed edge.
The unused edge is listed even though neither current path uses it.
Each series should confirm 12 final blocks under the original policy
and 36 under paired grants. Both include earlier transfers.

The reader checks the roster, signed frames, path sequence, timing,
omission and directional rights for a released block under the
declared sender updates. It compares the declared local outcomes with
reconstructed checkpoints. The raw manifest hashes the sorted list
of recording filenames. Each entry is lowercase SHA-256, two spaces,
filename and LF. The digest of local.json is separate. The normalized
comparison excludes raw file identities and roster-dependent checkpoint
bytes after checking them. The 42 fresh public pairs per recording
exclude two additional fixed synthetic registrations used in enroll.

## Effective contract series

Use each directory containing registration.json, effective.json,
observed.json and 32 recordings. These use the actual rule identifiers
from direct memory calls to the project's contracts, with synthetic clock
and finality inputs. The paired grants contain 14 directed edges each.
Now the unused edge lies outside both grants. Discarding that edge alone
allows two additional successful starts over the two directions.

```sh
python3 -IB "$lab/grant_evm_review.py" ../records/evm-first
python3 -IB "$lab/grant_evm_review.py" ../records/evm-second
```

Expect 32 trials, 2,828 sends and 10 confirmed exchanges in each set.
Check the normalized outcome and expect distinct raw manifests. This
reader checks the effective inputs against the pinned observations. It
does not execute contracts, verify a chain, measure finality, recover
private traffic or authenticate the local reason for an unsent block.
Only the local participants had the live application observations.
All cases have one operator and synthetic registrations.
