# INTEROP-004 · A device changes witnesses and restarts

This proposed offline exercise tests what a port exposes while its
witnesses change. The input can go to an operating system, router or
device team without access to the project lab, a network account, the
reference code or private keys. It tests a single operator-selected
handover. No method of distributing trusted time is assumed.

## Test input

Use the original [cases.json](cases.json) including its last LF.
Its SHA-256 is `2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df`.
The top-level object contains only `cases`. Each integer ID from 1
through 40 starts a new independent history. Process all 232 events
in order within their own histories. Do not sort by timestamp. Times
are unsigned integer seconds since the Unix epoch. Binary fields are
lowercase hex without a prefix.

Decode integer seconds exactly through 2^64 − 1. Decimal numbers above
2^53 can lose precision in a binary64 conversion. Read the original
decimal token or use a lossless parser. At the JSON boundary require
even-length strings of lowercase hex digits without spaces. A malformed
event encoding yields `REJECT` with no head before processing the clock,
proof or state. Valid hex carrying bad bytes still reaches the ordered
procedure below. Invalid commissioning prevents every event from
returning a head. The [supplemental cases](../interop-006/README.md)
exercise such failures separately.

1. Provision the port identified by `slot` with the supplied 312-byte
   [IXP3](../bootstrap-003/README.md#local-input) in `local` and 116-byte
   [IXP4](../bootstrap-004/README.md#inputs-for-equipment-developers)
   in `policy`. Treat only these local settings, the slot and the
   commissioning time as trusted. The switch time T is in IXP4.
2. At `commissioned` validate the height-one IXU2 Ethernet frame in
   `old` using [BOOTSTRAP-002](../bootstrap-002/README.md) and
   [BOOTSTRAP-004](../bootstrap-004/README.md#verification). All initial
   states in this exercise are valid. Commit the initial evidence and
   clock floor once. Bind them to this slot and policy.
3. For each member of `events`, apply `restart` before the observation.
   True means discard volatile state and reopen the last committed
   snapshot. A restart cannot commission the port again. Use `now` only
   if `trusted` is true. Either or both of `proof` (raw IXR4, no Ethernet
   header) and `successor` (complete IXU2 frame) may be supplied. An
   empty string means no input of that kind. An empty pair asks for the
   current decision alone.

## Ordered decision procedure

Check the [handover fields, signatures and name proofs](../bootstrap-004/README.md).
Use the following order to distinguish a rejected observation from a
valid but incomplete change. The exercise assumes atomic commits. Return
a decision only after committing its state.

1. Reject untrusted time and time below the committed floor. Reject every
   observation after a recorded conflict, leaving the entire snapshot
   including its clock floor unchanged. Otherwise persist the new clock
   floor, including when input validation later fails. Revalidate initial
   evidence at the earlier of now and T.
2. Before T return `INITIAL` with D1 when both inputs are empty.
   Any supplied input before T gives `REJECT`. At and after T never
   expose D1, even during a partition.
3. Recheck any retained certificate. A supplied invalid certificate
   gives `REJECT`. Check all selected signatures from each group.
   Different valid signature subsets for the same authorized keys and
   D2 are equivalent. If both groups authorized a different D2 for the
   same plan, retain both certificates and return `CONFLICT` immediately.
   This applies even after activation and without an accompanying state.
4. If D2 has never been installed, return `EXPIRED` when now is later
   than T + 120. Otherwise retain the first valid certificate. With
   none available return `WAIT_CERTIFICATE` and discard any accompanying
   state. With a certificate but missing or invalid state return
   `WAIT_STATE`. A valid state for its target installs D2.
5. For an installed D2 revalidate its frame and any supplied successor
   against the accepted target at the current time. Enforce the
   1,800-second age limit and both name expirations. Failure gives
   `REJECT` without replacing D2. Success gives `ACTIVE` with D2.
   T + 120 bounds the first installation only. A repeat cannot extend
   either the installation window or the signed validity period.

Only `INITIAL` and `ACTIVE` return a checkpoint identity. Neither is
a forwarding authorization. Other validation failures give `REJECT`
with no identity. A failed storage operation must prevent use of the
port. Storage faults are outside these histories.

## Output and comparison

Return an object with `request_sha256` for the unchanged request and
`answers` in case order. Each answer has exactly `id` and `steps`.
Return one object per event in `steps` with exactly `code` and `head`.
Use the uppercase codes above. A head is the 32-byte checkpoint
identity in lowercase hex or the empty string. Preserve the first
answer and its digest before comparison. State whether restart was
simulated or performed on the target device.

The reviewer compares whole histories and reports the one-based index
of the first different step in each failed history. Standard Python 3.13
suffices for comparison. No submitted program is run.

```sh
python3 -I -S -B experiments/interop-004/check_port.py port-answer.json
```

## Reproduction for reviewers

With the pinned BCP dependencies, rebuild into a new directory. Python
reopens its SQLite journal at every event. The Go test serializes a
snapshot on every step and reconstructs it at the 92 designated restarts.
Both programs share authorship. Agreement cannot establish independent
implementation, crash durability or conformance of real equipment.

```sh
set -eu
out=$(mktemp -d)
python3 -I -B experiments/interop-004/histories.py "$out/replay"
cmp experiments/interop-004/cases.json "$out/replay/cases.json"
cmp experiments/interop-004/oracle.json "$out/replay/oracle.json"
python3 -B -m unittest discover -s experiments/interop-004 -v
(cd experiments/name-001 && GOPROXY=off GOTOOLCHAIN=local go test -count=1 -run '^TestRotationHistories$' .)
```
