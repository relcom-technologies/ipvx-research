# ROUTE-009 · Checking the publication exercise

Only exercise.zip goes to the implementer. Record the first response,
its SHA-256, implementation revision, platform, toolchain and limitations
before disclosing the answer key or replay material. Use fresh directories.
Verify each archive against a separately obtained digest, then check
SHA256SUMS.txt inside. The inventories are unsigned.

## Device output

Extract review.zip as review. Compare a single regular data file with
the first recorded answer. Do not execute returned programs. The expected
answer is ASCII with LF, 512 rows and 13,772 bytes. This check needs no
BCP code, cryptography library, emulator or connection.

```sh
cmp review/expected.txt first.txt
```

| File | SHA-256 |
| --- | --- |
| cases.txt | `77ff1fe90dbba9fbd11a22d82184a5e4de88b68b04e6bdb8199bcd1176b60e21` |
| expected.txt | `65f9d5b10180ed3182bdc423428fbc8b95672f2c9dcbd07a48aec8f5a993bf6e` |

If outputs differ, keep both files. Identify the first differing row and
field using the task's output order. Report the first attempt separately
from any corrections. Clock values and permission changes are inputs.

## Public replay

Extract a trusted reader.zip as reader. Prepare Python 3.13 with
reader/bcp/requirements.lock. Extract recordings.zip separately as records.
Use only these data directories as input. Each contains effective.json,
answer.txt and 001.json through 512.json. This step uses no router, EVM,
account or live connection.

```sh
python3 -IB reader/experiments/route-009/propagation_review.py records/first records/second
```

One directory is also accepted. Every series must reproduce the normalized
reference. Comparing a pair additionally requires fresh frame identifiers
across the two series and different raw manifests. For the archived runs
also check the manifest values in the measurement record. The original
uses deterministic synthetic registration keys. No operator secrets are
needed.

Each file records Ethernet sends, local installation times, local decision
records and final application counters. Public replay checks the signed
frames and replays local decisions under the stipulated trusted updates.
Modeled delivery and receipt journal entries use the known test payload.
Actual installation times, decrypted data, writes, pending status and
reasons for silence still require local observations. A sender receives
no remote diagnostic from this exercise. Treat a started request with
no receipt as unconfirmed.
