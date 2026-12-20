# NAME-001, native IRS proof experiment

**Proposed offline profile 0.1.** This is the naming work item in the
[IPvX roadmap](../../docs/ipvx-roadmap.md). NET-001-L and wire BCP 0.2
remain unchanged. This experiment addresses native IPvX resolution. The
[earlier IRS questions](../bcp02-reg-001/README.md#8-трек-имён-name-001-кратко)
about DNS compatibility, ICANN collisions, confidentiality and system-wide
resolution require separate tests.

## Contract for implementers

Two readers given the same independently authenticated state, name, clock
and proof must return identical bytes or the same failure. A producer can be
untrusted. An implementation needs no vendor account, network, package or
Relcom service to run the public vectors. Never retry a failure over DNS.

The caller selects an IPvX namespace explicitly. The name is 1–253 ASCII
bytes, dot-separated labels of 1–63 bytes containing lowercase letters,
digits and interior hyphens only. No trailing dot, case folding, whitespace
trimming or implicit Unicode conversion. Reject a noncanonical input.
This profile defines no public DNS suffix or registry allocation.

The local trust input binds a 32-byte BCP profile (including chain, genesis,
node registry and policy deployment), a 20-byte naming registry and a 32-byte
root to **the latest accepted finalized checkpoint**. Obtain the current node
owner, active status and key epoch from that same checkpoint by NFT. A reply
cannot supply its own trust input. Validate clock, finality, ancestry and any
persisted high-water mark before installing this input. The fixtures model
those inputs directly. No registry deployment or trust bootstrap is implied.

An answer returns the full context and a 32-byte node NFT, plus the 20-byte
current owner and key epoch. The context must resolve locally to the full
[NodeRef](../../docs/proposals/bcp-0.2/README.md) tuple. The caller separately
selects and validates the connection rule SC for the source and destination.
A name gives no permission to forward, and contains no IP locator.

## Root and proof bytes

Use unsigned big-endian integers and SHA-256. Concatenation is written as
`||`. Numbers with a 0x prefix below are single bytes. Define the following.

- `K = H(ASCII("IPvX/NAME-001/key") || 0x00 || profile || registry || name)`.
- The occupied leaf is `H(0x00 || K || record)`. The record fields in order
  are serial (8), valid from (8), expires (8), NFT (32), owner (20), key
  epoch (8). All must be positive. Times are UTC seconds since Unix epoch,
  with the start included and the end excluded.
- The empty leaf is `E[0] = H(0x02)`. A parent is
  `P(left,right) = H(0x01 || left || right)`. Define
  `E[i+1] = P(E[i], E[i])` for all 256 levels.
- The response is version (one byte 1), presence (one byte 0 or 1), a
  32-byte bitmap, the 84-byte record if present, then one 32-byte sibling
  per set bit in ascending bit order. The exact length is required. The
  maximum is 8,310 bytes. This object may exceed the BCP link MTU. No
  fragmentation or transport extension is assigned here.
- Start at the leaf. At level i from 0 to 255, bit i is counted from the
  least significant bit of the final byte. If bitmap bit i is clear use
  E[i] as sibling. Explicit E[i] is noncanonical. If K bit i is zero the
  current value is the left child, otherwise it is the right child.
  The result after 256 steps must equal the local trusted root.

## State transitions and errors

A proposed issuer registers an unoccupied or expired name only for a
currently active target with that owner's consent. Before expiry the current
name owner must authorize updates. Reassignment also needs the new owner's
consent. Keep a strictly increasing uint64 serial per name across expiry and
deletion. Never wrap. A transfer or rotation invalidates the old answer until
a new record binds the current owner and epoch. Revocation removes the leaf.
These issuance rules are a model. Proofs establish contents, not the validity
of an issuer's decisions. An authenticated writer and an auditable registry
are open requirements.

[model.py](model.py) implements the transition checks with a set of
preauthenticated approvals for each exact operation. It retains serials
after deletion. Its in-memory checkpoint guard rejects rollback and
missing ancestry, and latches contradictory finalized statements.
Persistent recovery and authentication of these inputs are out of scope.

Apply errors in order. With untrusted or future time beyond five seconds
return `TIME_UNTRUSTED`. Reject a header older than 1800 seconds with
`STATE_STALE`. Reject a malformed name with `BAD_NAME`, invalid proof bytes
with `BAD_PROOF`, and a root mismatch with `ROOT_MISMATCH`. Only proven
absence returns `ABSENT`. A malformed occupied record gives `BAD_RECORD`.
Outside its validity interval return `EXPIRED`. If current node data are
missing return `UNAVAILABLE`. If inactive or inconsistent return `NODE_CHANGED`.
Otherwise return `FOUND` and the record. An invalid reply cannot replace
a previously accepted root. Discard cached answers on any checkpoint change.

## Test plan

Freeze positive, negative, reassignment, expiry, rotation, stale state,
cross-context and malformed vectors. Exercise the same cases in Python
and Go using only standard libraries, offline. Compare every result including
all 84 bytes on success. A single disagreement fails the test. The two
readers in this repository share authorship. External implementations,
independent operators and the IPvX 1.0 acceptance exercise remain open.

Run the following inside `experiments/name-001` with Python 3.13 and Go 1.24
or later. The Python check regenerates the vectors in memory and compares
them byte for byte with [vectors.json](vectors.json). The Go reader uses
the frozen file without running Python. All binary vector fields use lowercase
hex with no prefix. A null node means unavailable registry data.

```sh
python3 -B -m unittest -v
GOPROXY=off go test -v reader.go reader_test.go boot.go boot_test.go
GOPROXY=off go vet reader.go reader_test.go boot.go boot_test.go
```

The last two commands include [BOOTSTRAP-002](../bootstrap-002/README.md).
The Go verifier checks the two recorded admission sequences, witness
signatures, device keys, registry digests and name proofs. It requires the
public test pins and trusted clock separately from the received frames.
For NAME-001 alone omit both `boot*.go` files.
Add `corpus_test.go` to both Go commands for the separate 48-case
[INTEROP-002](../interop-002/README.md) transcript comparison.
