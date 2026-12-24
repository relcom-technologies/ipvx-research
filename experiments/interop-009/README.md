# INTEROP-009 · Offline sender comparison

**Implementers** start with [sender.md](sender.md) and [cases.json](cases.json).
Those files specify the inputs, the decision rules and the answer format.
Record the first answer before consulting the comparison material. The
[input archive](../interop-001/README.md#pack-the-exercises-for-another-team)
also includes a blank form. The reviewer keeps the answer key separately.

## Scope

This proposed application interface covers batch offsets, acknowledged
progress, timing and one path change after admission. The sender receives
a trusted length and SHA-256, as in the [receiver exercise](../interop-008/client.md).
The clock and incoming ACK contents are explicit inputs. The data source
is fixed to 40,961 bytes for this exercise. No key, transport implementation,
account or network connection is required to answer. IXO2 and the meaning
of previously published cases are unchanged.

| Cases | What changes |
| --- | --- |
| 1–2 | Ordinary transfer and equal timestamps |
| 3–18 | Intermediate and final deadlines, delayed switch and late receipt |
| 19–32 | Ordering, mismatched ACKs, digest, second timeout and completion |
| 33–43 | Grant extension and expiry at each step |
| 44–48 | Independent expiry of paths, clock regression and renewal after a switch |
| 49–50 | Absolute limit of 190,000,000 microseconds |

## Evidence from 2026-12-19

- [generate.py](generate.py) creates the 50 input histories without
  running a sender. [model.py](model.py) implements a decision table
  without importing any transport code.
- [ports.py](ports.py) drives the existing [Go and Python senders](../interop-008/ports/README.md)
  in separate local processes. Both use the same public source object,
  the Python seed from the framed trial. The adapter verifies every
  emitted frame on the first link and compares its plaintext to the file.
  It supplies a synthetic, authenticated ACK on the adjacent link for
  each ACK event. There is no live receiver in this exercise. The adapter
  requires the explicit STOP response and exit status 1 before filling
  the remaining events with the frozen state.
- A separate agent in the same team received only the two public inputs.
  It wrote [sender.cjs](sender.cjs) on Node.js 22.20.0, macOS arm64.
  Its first submission was byte-identical to [expected.json](expected.json)
  and is preserved there without reformatting. The decision table and
  both port responses also matched these bytes. SHA-256 of that answer
  is `31e22f30bb9baf7a2766e0aff275b871ae8c0304742631af932b5138f0d1b5f2`.

All 509 steps agreed. Each port emitted 1,001 DATA frames in 147 batches
including retries. The answers contained 110 ACKs, 99 grant extensions,
16 switches, 13 completions and 124 STOP entries. The latter include the
events after the first rejection in each of 37 stopped histories. The
four local programs do not count as four independent implementations.
The optional comparison adds 50 cases to the vendor kit. No result here
settles interoperability between operators or adoption of a standard.

## Reproduce

From this directory use Python 3.13, the [locked dependencies](../../bcp/requirements.lock),
Go 1.26, a C compiler with OpenSSL 3 for the shared port build and Node.js
22. The reviewer alone uses only the Python standard library.

```sh
set -eu
out=$(mktemp -d)
python3 -I -S -B generate.py > "$out/cases.json"
cmp cases.json "$out/cases.json"
python3 -I -S -B model.py cases.json > "$out/model.json"
cmp expected.json "$out/model.json"
node sender.cjs cases.json > "$out/sender-answer.json"
python3 -I -S -B check_sender.py "$out/sender-answer.json"
python3 -B -m unittest -v
```

[check_sender.py](check_sender.py) checks the two reference hashes and
reads each submission as bounded JSON data. Exit 0 means every response
matched. Exit 1 lists differing cases and the first differing event in
each, numbered from one. Exit 2 indicates invalid input or reference data.
A match says nothing about how a submission was produced.
