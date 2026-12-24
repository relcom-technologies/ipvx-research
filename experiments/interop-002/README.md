# INTEROP-002 · Signed cold-start transcripts

Proposed, offline, version 1. This supplements the 91 cases in
[INTEROP-001](../interop-001/README.md) with a separate 48-case score.
Implement from the public formats and [cases.json](cases.json). The
independent implementation team needs no reference code, service,
private credentials, signature from Relcom or access to a test machine.
The cases are public. The [rights question](../../README.md#content-and-dependency-rights)
remains open. A passing result confers no licence, membership or release.

## Inputs

Use the original ASCII JSON bytes including one final LF. SHA-256 is
`ab5d844588ace94b31902d4d550946d81510842d92e71ba5de25e27ebc7ad29c`.
Require schema `INTEROP-002/1` and 48 cases with integer IDs 1 through 48.
Start each case with an empty state and no cached names. Binary fields
are lowercase hex without a prefix.

| Case field | Input |
|---|---|
| id | Case number |
| source | Slot 1 or 2 whose authorization will be withdrawn |
| devices | Four local SHA-256 fingerprints of device key pairs, by ascending slot |
| witnesses | Four local Ed25519 witness public keys in bitmap order |
| now | Trusted UTC second for checking both heights |
| trusted | Local clock trust flag. False requires rejection |
| pcap | Untrusted, complete issuer-link capture |

The five local inputs after id are separate from the capture. Never take
pins or wall time from a frame or PCAP timestamp. Use **only** the fixed
profile, starting anchor, target IDs and registry specified in
[BOOTSTRAP-002](../bootstrap-002/README.md#reconstructing-the-fixture-without-the-reference-code).
No companion report or data capture is required.

1. Parse classic PCAP using little-endian fields. Require exactly the
   24-byte header `d4c3b2a1020004000000000000000000ffff000001000000`.
   Parse exactly 15 records, no trailing bytes. Each starts with four
   unsigned 32-bit words for seconds, microseconds, captured length and
   original length. Require positive seconds, microseconds below 1,000,000,
   nondecreasing timestamps and equal lengths between 60 and 1,514 inclusive.
   Consume exactly that many Ethernet bytes. Reject captures over 22,974 bytes.
2. Follow the [BOOTSTRAP-002 frame and order rules](../bootstrap-002/README.md#fixed-binary-test-format).
   Verify all four challenges and replies, device pins and distinct keys.
   Require the same four admitted pairs in every state update. Require
   the prescribed topology and withdrawal direction.
3. Verify each [IXB1 statement](../bootstrap-001/README.md#binary-test-object),
   including every indicated signature, even the fourth. A mask selects
   three or four of the four witnesses. Different subsets signing the same
   body yield one checkpoint identity. Require agreement across ports on
   each height, the prescribed predecessor and nondecreasing signed times.
   Check the entire history against the supplied `now` and `trusted`.
4. Check each commitment and both [NAME-001](../name-001/README.md)
   membership proofs against that statement. Use the same `now` for name
   validity. A fully signed inconsistent state fails the case.

## Outputs

Write one JSON object with exactly `request_sha256` and `answers`.
Use the lowercase digest above and a list in case order. Each answer has
exactly `id`, `code`, `initial` and `final`. For `ACCEPT`, return the
two 32-byte checkpoint identities in hex. For `REJECT`, use the empty
string in **both** digest fields. Any error rejects the entire case.
No partial authorization or fallback is allowed. Keep the answer under
1,000,000 bytes. Keep the original result, input digest, compiler version,
source revision and discrepancies before inspecting expected answers.

## Review and reproduction

Run from the repository root. The first command uses only the Python
standard library and compares a supplied answer without executing any
participant code. The local readers use Python with the pinned BCP
packages or Go 1.24 with its standard library.

```sh
python3 -I -S -B experiments/interop-002/check_boot.py boot-answer.json
python3 -I -B experiments/interop-002/read_boot.py local-boot.json
python3 -I -S -B experiments/interop-002/check_boot.py local-boot.json
python3 -B -m unittest discover -s experiments/interop-002 -v
(cd experiments/name-001 && GOPROXY=off go test -v reader.go boot.go corpus_test.go)
```

To reconstruct both files from the recorded captures use a new directory.

```sh
python3 -I -B experiments/interop-002/generate.py regenerated-boot
cmp regenerated-boot/cases.json experiments/interop-002/cases.json
cmp regenerated-boot/oracle.json experiments/interop-002/oracle.json
```

Two inputs replay the recorded issuer captures under their original pins.
Other inputs change the clock, direction, pins or bytes, or apply fresh
signatures from deterministic public test keys. Some cover different
witness subsets. Others contain valid signatures on incorrect predecessors,
state commitments or name roots. The original measurements are unchanged.
The comparator uses the recorded checkpoint IDs for success and explicit
failure expectations for the mutations. It shares the report checks of
INTEROP-001. The Python and Go readers have a common author and matched
all 48 cases locally. These results establish neither operator independence
nor live network finality.
