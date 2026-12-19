# INTEROP-008 · Opaque file receiver

Implement the receiving side of a file transfer using only this description
and [cases.json](cases.json). The input file SHA-256 is
`7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1`.
This optional offline exercise proposes an application interface. It does
not change the fixed source in the STREAM-002 IXO2 opening or require any
particular wire encoding, language, operating system or service.

## Inputs

The JSON object has integer `schema` 1, an array `chunks` of hex strings
and 32 ordered `cases`. Use a fresh private empty file for each case. At
open the client receives only `total` (bytes) and `sha256` (the expected
SHA-256 of the entire file in lowercase hex) from a trusted caller.
Feed `records` to it one at a time in order. Each record supplies `lane`
(0 primary or 1 alternate), `first` (batch start in bytes), `offset`
(byte position) and the literal bytes obtained by decoding the hex string
at zero-based index `chunk`. Never reconstruct the content from its offset.
The caller has already checked permission, link order and authentication.
The client must still validate the shape, order and content below.

## Receiver rules

1. Start on lane 0 with P = F = 0. P is the next position expected on the
   current lane. F is the length of the contiguous file already stored.
   A batch starts at a multiple of 10,240 with 0 ≤ first < total. Its end
   E is the smaller of first + 10,240 and total. Require first ≤ offset < E,
   offset a multiple of 1,280, and exactly min(1,280, E − offset) bytes.
2. Allow one change from 0 to 1 only at offset = first. The new first must
   equal F or, if F > 0, floor((F − 1) / 10,240) × 10,240. Set P to first
   on this change. Preserve F and the file. Returning to 0 fails.
3. Require offset = P. If P < F, read the already stored range and compare
   every byte. Require equality, leave the file and F unchanged and report
   `MATCH`. If P = F, append all supplied bytes, advance F by their length
   and report `STORE`. P > F fails. On success advance P by the record
   length in either case.
4. Only when P = E, acknowledge all bytes through E exclusive. When E is
   also total, synchronize the file, reopen it and verify its size and
   SHA-256 before issuing this final acknowledgement. Keep the verified
   file private and immutable. On a lost final acknowledgement the whole
   last batch must be compared again before repeating the verified digest.
   Its previous verification can be reused. A stored F at end of file
   alone never permits an acknowledgement.
5. On the first error discard the transfer. Report `STOP` on that record
   and for every later record in the same case without reading or writing
   more file data or issuing acknowledgements. Start the next case fresh.

## Return a JSON file

Submit `client-answer.json` in UTF-8, at most 262,144 bytes, without
duplicate keys. Include exactly `cases_sha256` (the input digest above)
and `answers` in input order. Each answer contains only the original
integer `id` and an array `steps` with one object per input record.
Each step has exactly these five fields.

| Field | Value |
| --- | --- |
| `code` | `STORE`, `MATCH` or `STOP` |
| `p` | P after the step |
| `f` | F after the step |
| `ack` | Cumulative end offset when an acknowledgement is due, otherwise JSON null |
| `digest` | Lowercase hex SHA-256 in a final acknowledgement, otherwise JSON null |

For `STOP` use JSON null for all four fields following `code`. Positions
are integers in bytes, from 0 through 1,000,000,000. Do not use booleans,
fractional numbers or numeric strings. Save the original answer and its
digest before review. Record the platform and any deviations separately.
