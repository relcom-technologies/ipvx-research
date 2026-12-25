# Trial of the input archive, 25 December 2026

Question: can someone who has only the unpacked `ipvx-inputs.zip` answer the 91
cases of [INTEROP-001](../README.md)?

A fresh assistant context of this project got the archive built from
[16cc56ae](https://github.com/relcom-technologies/ipvx-research/tree/16cc56aef1413da2d3b9986f225febcc0c9010f6)
(SHA-256 `3ccc1ec1c480ae5a82f7b16cacbb7395c5ec7cecdee35b90b6656674a439b17f`)
and was told to read nothing else. It wrote a Python reader and froze its
first answer before anyone compared it. **88 of 91 cases matched.**

| Case | First answer | Expected | What the documents say |
| --- | --- | --- | --- |
| 10, wrong ciphertext hash under valid signatures | AUTH_FAILED | INVALID_PAYLOAD | No code stated |
| 11, ciphertext that does not decrypt | AUTH_FAILED | INVALID_PAYLOAD | No code stated |
| 23, block hash differs between the two Ethereum clients | FINALITY_REQUIRED | STATE_UNAVAILABLE | No code stated |

The [notes](notes.md) mark 10 and 11 as unsure and 23 as a guess. They already
did so when the comparison ran. The assistant then edited their wording without
being told the result. Four other guesses (19, 35, 36, 37) and three
other unsure cases (15, 31, 48) matched. The notes list the other gaps.

The assistant also judged whether a [whole node](coverage.md) could be built from
the archive: of 15 topics it found one covered, nine partly covered and five not.
A frame reader can be built. A node that joins someone else's network cannot.

## Limits

- The reader has the same team and the same kind of author as the project code.
  It is not an independent implementation.
- Separation was by instruction. The notes name what the tool showed the
  assistant besides the archive.
- The archive itself reveals the expected codes of cases 29 and 30.

## Files

[Reader](reader.py), [first answer](answer.json), its [hashes](first.sha256),
[notes](notes.md), [coverage](coverage.md) and [comparison](comparison.json). In `first.sha256`,
`../kit/request.json` is the request inside the unpacked archive. To repeat the
comparison, unpack the reviewer archive and run in its root:

```sh
python3 -I -S -B experiments/interop-001/kit.py check /path/to/answer.json
```
