# STREAM-013 · Local choice of two IXO3 paths

This proposal tests a source decision using its own BCP advertisements
and state. It grants no forwarding rights. The source cannot see the
other end's route cache. This is a local interface, with no new network
bytes, negotiated fallback or change to BCP 0.2.

## Question and limits

A cheap route may carry the opening but exclude bulk DATA. The exact
return path may permit a short receipt but exclude the longer phase 2
receipt. The cheapest eligible primary may also intersect every backup.
Can the source find a complete permitted pair before opening and still
stop when the receiver cannot reply?

## Inputs from local admission

Use one guarded view and clock. Apply [ROUTE-001](../route-001/README.md)
to every signed, current advertisement, including each eligible first
edge and a live first session. Use the same packet and latest state checks
and propagate state or clock errors. Enforce both endpoint roles and the
connection, edge, version, epoch, role, traffic, size and hop limits.
Paths are simple with one to seven edges. Reject over 256 distinct
eligible forward offers instead of truncating the set.

For forward traffic 0 check the same directed path and rules for a
144-byte ciphertext and a 1,308-byte bulk ciphertext. Apply the BCP
envelope limit of 1,500 bytes to the opening only. The bulk records
have their own envelope. For traffic 1 require that a permitted chain
of reverse edges exists along these exact nodes for the current reverse
connection. Check 60 bytes for bulk ACK and 154 or 186 bytes for the
phase 1 or phase 2 receipt. Apply the BCP envelope limit to each
receipt. Use the actual edge count for the policy hop check, as in
ROUTE-001. All sizes include authentication tags.

The reverse test uses local rules only. It must never invent a reverse
advertisement, session or receipt. The peer must independently select a
live, permitted, exactly reversed path before replying. Verify every
actual hop and the [IXO3 opening](../stream-006/opening.md). Recheck the
selected path on use. A withdrawal, cache expiry or missing receipt must
not silently substitute a different path in an opened stream.

## Portable ranking exercise

Input is one binary document followed by EOF. All integers are unsigned
big-endian. The document begins with a 2-byte count from 0 to 256.
Each of the counted records in order contains these fields.

| Field | Bytes | Rule |
| --- | ---: | --- |
| Mask | 1 | 1 for primary only or 3 for both lanes |
| Forward cost | 8 | At most h × (2^32 − 1) |
| Edge count h | 1 | 1 through 7 |
| Ordered nodes | 32 × (h + 1) | Distinct positive identifiers, same source and destination across records |
| Ordered edges | 40 × h | Each has an opaque 32-byte rule and 8-byte version |
| First session | 32 | Opaque local session ID |

Each record represents one eligible forward route. The mask reports
which reverse sizes passed. Inputs here are local projections after
admission. Do not accept these bytes from a peer as evidence of rights.
Reject repeated forward identities (nodes, edges and session), even if
their costs or masks differ. Reject an invalid field, missing or extra
byte, or count above the bound with exit 1 and no output.

Sort by forward cost, edge count, numeric node sequence, ordered
(rule, version) sequence and first session, all ascending. For each
primary in this order try every backup in the same order. Require mask
3 on the backup, distinct node sequences and disjoint sets of interior
nodes. The first complete pair wins. A shared direct path cannot serve
as both lanes even under different rules. If no pair exists output a
single zero byte. On success output byte 1 followed by two 2-byte
zero-based indices into the original document, primary then backup.
Both valid decisions exit 0. Keep malformed input distinct from absence
of a pair. This interface is only for cross-checking the rank decision.

The [input file](cases.json) is UTF-8 JSON with schema
`STREAM-013/cases/1`. Its `cases` array contains 56 independent rows.
For each row decode `bytes` from lowercase hexadecimal and run one
decision with fresh state. Do not repair malformed documents. Preserve
the first results before consulting project answers. Report the SHA-256
of the input file as `cases_sha256` in lowercase hex and an `answers`
array in original order. Each answer has the original integer `id`,
integer exit status `exit` and lowercase hex `bytes` for standard
output (empty string on failure). Use schema `STREAM-013/expected/1`.
This exercise has no effect on the nine scored comparisons.

## Checks fixed before the experiment

- Compare separate Go and Python readers, including reordered offers,
  tied costs, full-width identifiers, a primary with no partner,
  asymmetric receipt limits, direct paths, overlap and invalid documents.
- With public synthetic BCP state, exercise both directions of the
  42-node fixture. Show a completed opening over the stock pair and
  one that avoids a cheaper restricted path. Refuse when no disjoint
  pair survives. Repeat after loss of local authority or liveness.
  Withhold a reverse advertisement locally at the peer and require no
  completed opening even if the source predicted adequate policy.
- Retain the prior suites for the original fixture. Do not count
  this as a new independent operator, a live registry check, a grant,
  a timer measurement or a standard identifier.
