# ROUTE-009 · Checking the two-request exercise

Only exercise.zip goes to the implementer. Record the first response,
its SHA-256, implementation revision, platform, toolchain and limitations
before disclosing the answer key or replay material. Use fresh directories.
Verify each archive against a separately obtained digest, then check
SHA256SUMS.txt inside. The inventories are unsigned.

## Device output

Extract review.zip as review. Compare a single regular data file with
the first recorded answer. Do not execute returned programs. The expected
answer is ASCII with LF, 2,312 rows and 87,362 bytes. This check needs no
BCP code, cryptography library, emulator or connection.

```sh
cmp review/expected.txt first.txt
```

| File | SHA-256 |
| --- | --- |
| events.txt | `ce79d905e999cfb2edf50f27a2e0ff9b2f0f256165907c6632ddce20f14f7671` |
| expected.txt | `451dea6ef000f3ba19cc3fdf9746fb35d0b69041427ff8fd13a58c1784e6b2b8` |

If outputs differ, keep both files. Identify the first differing row and
field using the task's output order. Report the first attempt separately
from any corrections. Clock values and permission changes are inputs.

## Public replay

Extract a trusted reader.zip as reader. Prepare Python 3.13 with
reader/bcp/requirements.lock. Extract recordings.zip separately as records.
Use only these data directories as input. Each contains effective.json,
events.txt, answer.txt and 001.json through 160.json. This step uses no router, EVM,
account or live connection.

```sh
python3 -IB reader/experiments/route-009/settlement_review.py records/first records/second
```

One directory is also accepted. Every series must reproduce the normalized
reference. Comparing a pair additionally requires fresh frame identifiers
across the two series and different raw manifests. For the archived runs
also check the manifest values in the measurement record. The original
uses deterministic synthetic registration keys. No operator secrets are
needed.

Each numbered file contains the Ethernet sends, sender update, receipt
arrivals, application writes and reports. The reader checks signatures,
the order of sends and the supplied schedule. It reconstructs the
application reports from the observed prefix of each event stream.
The supplied plaintexts, phases, result bytes and local decisions are
test inputs or declarations. Public ciphertext alone cannot establish
what the application actually stored or when a local update happened.
The exercise uses in-memory journals on a synthetic clock. It does not
establish restart recovery or general exactly-once execution.
