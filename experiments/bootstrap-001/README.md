# BOOTSTRAP-001, local checkpoint transport model

**Proposed BCP-N prerequisite.** This is an offline parser, trust-boundary
test and restart model. It does not implement native blockchain consensus,
Ethereum light-client verification, a validator network or BCP-N. It does
not convert a BCP-T observation into native evidence.

## Why a separate bootstrap path

[BCP 0.1](../../docs/proposals/bcp-minimal-0.1.md) identifies a circular
dependency. An uninitialized node needs verified state to authorize a
session, but cannot use such a session to fetch its initial state.
The proposed local port accepts exactly one bounded object type before
admission. It has no forwarding operation, remote address, transaction,
data payload or fallback to an IP service. Bind one instance to a
physically selected interface and a locally provisioned network profile.

For this **test trust model only**, provision the following offline inputs
with the device. They are selected by each network, independently of Relcom.

- A 32-byte deployment profile, starting height, 32-byte predecessor hash
  and four distinct public Ed25519 test keys in a fixed order.
- A trusted clock and a durable local checkpoint journal bound to those
  inputs. Loss of clock trust stops use. Loss of the journal requires
  explicit reprovisioning. A peer cannot initialize or replace these pins.

The model accepts a statement bearing at least three of those four
signatures. The keys stand in for test witnesses. Their agreement cannot
prove blockchain finality. They have no BCP forwarding rights. A production
profile still needs its own finality verification, key rotation, recovery,
resource bounds, and an audit of every dependency below this interface.

## Binary test object

All integers are unsigned big-endian. The signed body is ASCII `IXB1`,
profile (32 bytes), height (8), UTC timestamp (8), predecessor digest (32),
execution state commitment (32), naming registry address (20) and NAME-001
root (32). The digest is SHA-256 of ASCII `IPvX/BOOTSTRAP-001`, a zero
byte and this body. Every signature covers exactly this same domain and
body. Append a one-byte bitmap with bits 0–3 selecting the provisioned keys
and exactly one 64-byte signature per set bit in ascending slot order.
The bitmap is excluded from the digest. A different subset endorsing the
same statement cannot create a new state. No trailing bytes are allowed.

The signed timestamp must be strictly positive. Reject zero even with
valid signatures, a later positive trusted clock and unexpired names.
Profile, predecessor, execution state commitment, registry and name
root must each contain a nonzero octet. These constraints also apply
when IXB1 is embedded inside IXU2.

Admit only the next height extending the saved digest. Reject stale, future,
skipped, unsigned, misbound and malformed statements. A valid conflicting
statement at the saved height or a signed fork at the next height stops the
port persistently. Reject unsigned garbage without locking out valid peers.
One checkpoint carries two commitments, no node records. The name proof and
node state still need independent validation against these commitments.

## Local reproduction

From the repository root with the BCP Python requirements installed, run

```sh
python3 -B -m unittest discover -s experiments/bootstrap-001 -v
```

The exercise starts at an offline anchor, advances two checkpoints, restarts,
then tests rollback, equivocation, expiry and malformed witnesses with sockets
disabled. The naming test binds a synthetic node table and a NAME-001 proof
to the same signed statement. All keys belong to a single test harness.
No EtherType, public trust list, wallet or network admission is assigned.
