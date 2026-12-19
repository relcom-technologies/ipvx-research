# Offline review of ROUTE-009 Ethernet worker results

Use only this trusted reviewer and the submitted data files. Verify
the package digest against the expected revision. Never run a submitted
worker, controller or script. Obtain the expected SHA-256 of the installed
worker independently of its receipts. Ask for the frozen source revision,
build environment, trial identifiers, first outcomes and any repeat notes.
Keep the operator's statements separate from the machine observations.

Use Python 3.13 and the packages pinned in bcp/requirements.lock in an
isolated environment. The check itself needs no network, Docker, project
account or privileges. From the directory containing this file, set
RECORDINGS to the local directory containing only go7 and go13. Set
DIGEST to the expected 64 lowercase hex characters. Put the output
outside the input tree.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
python3 -I -B "$lab/mixed_review.py" "$RECORDINGS" "$DIGEST" > "$out/replay.json"
```

Require exit status zero. To reproduce a published series also compare
the entire JSON file with its retained result using cmp. Each placement
has twelve archives in the order single, passive, cross, then challenge
before confirm and pending before installed. Each outer tar must contain
one inner Ethernet recording and exactly the required signed generation
receipts. The historical go labels specify the placement under review.
They carry no evidence of the programming language.

The checker verifies the event histories, frames, delay and final session
on every link. It reconciles local generation counters with observed
transmissions and decisions and verifies the event segment digest, the
checkpoint and executable digest in each signed receipt. It compares
the protocol outcomes with twelve all-Python controls bundled here.
Those controls pin earlier measurements and exclude their public keys
from reuse. Trial keys must also be distinct across all submitted trials.
Different clocks, identifiers and wire hashes are expected across runs.

A separate Go source check in the research repository accepts only the
original inner files. To prepare them, use the result just computed, never
a submitter's index. Discard an incomplete output directory on error.

```sh
python3 -I -B "$lab/mixed_export.py" "$RECORDINGS" "$out/replay.json" "$out/raw"
```

A successful replay means the recordings satisfy the tested conditions.
The local operator controls the fixture and synthetic identities. Neither
the recorded digest nor the signatures provide remote attestation. Obtain
independent authorship and operating evidence separately.
