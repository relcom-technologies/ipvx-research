# ROUTE-009 · Checking a restarted router

Use three separate directories. Verify the archive identities and
each SHA256SUMS.txt. Prepare Python 3.13 and bcp/requirements.lock
before disconnecting from external services. Use only a trusted
queue and reviewer. No network access or account is required.
Keep the first outcomes, including incomplete trials.

## Supplier queue

Freeze the build, then follow START.md in the exercise package.
Use a fresh recording directory outside the tools. Here is the
first queue command for the supplier's own controller.

```sh
python3 -IB experiments/route-009/rejoin_queue.py 0 0 data early ../records/0-0-data-early.json
```

Name each recording PRIMARY-BACKUP-MODE-TIMING.json. Keep process
exit status and application observations separately. Only the public
recordings and their SHA-256 values go to the reviewer. Never send
private keys or executable files.

## Public reviewer

Check each file digest first. Use a directory with only the 48 files
for one build. The reader does not launch a supplier program.

```sh
python3 -IB experiments/route-009/rejoin_review.py ../records/0-0-data-early.json
python3 -IB experiments/route-009/rejoin_series.py supplier ../records
```

The public comparison digest covers the ordered 48 cases with
fresh values normalized by the verified frame history. Compare it
only after preserving the original results. The reviewer checks
signatures, session pairing, paths, continuity of encrypted data and
the number and size of sends. It cannot certify process termination,
local storage, unsent decisions, decryption or independent ownership.

For the project's three mixed rotations, prefix each filename with
the rotation and a hyphen, include measured.json and use
`python3 -IB experiments/route-009/rejoin_series.py project ../records`.
This mode also compares local declarations across the three series.
It does not replace checking those outcomes at the actual endpoints.

For the full local comparison use the three mixed rotations in one
directory and three ordinary supplier directories named wasm, js and
go under a second directory. The latter also contains the project's
own declarations in wasm.json, js.json and go.json, outside each
supplier folder. This is separate from checking another team's data.

```sh
python3 -IB experiments/route-009/rejoin_series.py compare ../mixed ../singles
```

The comparison requires distinct public keys across all 288 trials.
Each set of 48 must match on the normalized signed history and
declared application and control results. Omit private test material
and do not add a supplier executable to these directories.
