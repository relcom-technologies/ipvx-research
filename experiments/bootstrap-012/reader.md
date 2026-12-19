# BOOTSTRAP-012 · Portable IXR2 relay reader

Implement a program that decides whether a relay could admit a fresh DATA
packet in each direction at a given instant. The only companion document
is BOOTSTRAP-009 `assembly.md`. Use its byte definitions for IXP3,
Ethernet, IXU2, IXB1, state commitments, names, proofs, identities and
Ed25519 signatures. The interface, certificate rules and state transitions
below replace the two-height exercise in that document.

## Input and process contract

Run with no arguments. Read one binary transcript from standard input
through EOF. All integers are unsigned big-endian. All lengths are in
octets. Literal tags are ASCII with no terminator. The maximum file size
is 96,990 octets. No padding or trailing data is allowed.

| Header offset | Size | Value |
| --- | ---: | --- |
| 0 | 4 | `IXR2` |
| 4 | 312 | Local IXP3 pins |
| 316 | 1 | Relay slot, either 3 or 4 |
| 317 | 1 | Event count, 1 through 96 inclusive |

Immediately after the 318-octet header, read exactly that many events.
Each event starts with two octets of elapsed milliseconds followed by
two octets of frame length and exactly that many frame octets. Elapsed
time is measured from UTC second 2000000000. It must be in 0 through
26000 inclusive and nondecreasing. Process ties in file order.

- The first event must carry a complete height 1 update at elapsed time
  zero. This counts toward the event limit.
- A subsequent event with zero frame length is a query.
- Any other event carries one complete update. Updates have no separate
  opcode. The height comes from the signed body.

Validate the entire transcript before writing any result. A bad argument
count, read failure, incorrect length or count, out-of-range value,
clock regression, malformed frame, failed check below or inconsistent
history rejects the whole input, even after a valid query. Write nothing
to standard output, write exactly `REJECT` followed by one LF (0x0a) to
standard error, then exit 1. On success exit 0 with empty standard error
and only the binary query results on standard output. A valid transcript
with no queries succeeds with empty standard output.

## Commissioning and frame checks

Each invocation starts with empty state. A trusted local caller supplies
the pins and an exact clock. Use standard SHA-256 and Ed25519 verification.
There is no enrollment exchange, vote-group count, PCAP wrapper, private
key, network access or system clock read in this exercise.

1. Validate IXP3 as in `assembly.md`. Both network and registry must be
   nonzero. The four witness keys and four device pins together must be
   eight distinct nonzero 32-octet entries. Derive `profile` and `start`.
2. Obtain the four device key pairs from the first update in slot order.
   Match the SHA-256 digest of each signing and encryption key pair to
   its device pin. The four witness keys and eight device public keys
   together must be twelve distinct nonzero keys. Keep these pairs fixed.
3. Reconstruct the two name records, root and exact proofs as in
   `assembly.md`. Reject coincident name keys. The 556 support octets in
   every frame must equal the 256 pair octets, the 150-octet proof for
   `one.lab` and the 150-octet proof for `two.lab`, in that order.
4. Require the exact 14-octet Ethernet header for slot 5 sending to the
   header's relay slot with EtherType 0x88b5. Require `IXU2`, that same
   relay slot, a one-octet selector and the two-octet certificate length.
   The certificate begins at offset 22. Support follows it immediately.
5. Reconstruct the state commitment from the fixed registry template
   and device pairs in `assembly.md`. For selector 0 use `null` for W.
   For selector 1 use `[1,2]`. For selector 2 use `[2,1]`. Reject any
   other selector. Check the entire 168-octet IXB1 body, including the
   local profile, state commitment, registry and name root.
6. Require the following sizes and values. H denotes height. Signed
   timestamps are whole UTC seconds. Compute the issue time in
   milliseconds as 1000 times the difference between the timestamp and
   2000000000, checking the range before converting. An update must
   never be presented earlier than its signed issue time.

| Height | Timestamp | Selector | Signers | Certificate | Full frame |
| --- | --- | --- | --- | ---: | ---: |
| H1 | 2000000000 | 0 | All four, mask 0x0f | 425 | 1003 |
| H2 through H8 | 2000000001 through 2000000021 | 0, 1 or 2 | Any three of four | 361 | 939 |

Only these heights are valid. The mask immediately follows the body.
Only the low four bits are available. Each set bit indicates one
64-octet signature in ascending slot order. Verify **every** signature
over the exact domain-separated message from `assembly.md`. Compute
identity as SHA-256 of that message. Different valid signing subsets
can authenticate the same identity. Check every frame in full, including
duplicates and expired statements.

## State and gaps

Maintain a record for each seen height, the highest authenticated height
(`target`) and the last installed height (`installed`). Both counters
start at zero. Apply these rules on each update at height h.

1. H1 must name `start` as its predecessor. Two statements at the
   same height must have identical identities. Signed timestamps must
   increase strictly with height across all seen heights, including
   across gaps. Arrival order may differ from height order.
2. Check both adjacent links whenever possible. If height h−1 is
   known, its identity must match the new predecessor. If height h+1
   is known, its predecessor must match the new identity. A missing
   neighbour defers that link check until the neighbour arrives. Any
   contradiction rejects the file.
3. Remember the identity, predecessor, signed time and selector. Raise
   `target` to h if h is higher. Install the presented frame only if
   h equals `installed + 1`. Every update can advance installation by
   at most one height. A previously seen higher frame must be presented
   again for installation. An older valid frame leaves both counters
   unchanged. Repetition never resets the signed issue time.

For example, after H1, H3, H2 the two counters are 3 and 2. A query
returns the four hexadecimal octets `03 02 04 04`. Repeating H3 advances
the installed height to 3. Ending with a gap is valid.

## Query reply

For each query append exactly four octets, in order, with no count,
separator or newline. The first is `target`, the second is `installed`,
the third is the decision for 1 to 2 and the fourth is the decision
for 2 to 1. Queries leave the state unchanged. For each direction use
the first matching row.

| Condition | Decimal code | Meaning |
| --- | ---: | --- |
| `target` exceeds `installed` | 4 | UNAVAILABLE |
| Query time is at least 4500 ms after the installed statement's signed issue time | 3 | EXPIRED |
| The installed selector equals this direction's source slot | 2 | POLICY_DENIED |
| Otherwise | 1 | SENT |

These are local eligibility results. SENT assumes a usable route and
otherwise valid new DATA. The reader does not process a packet, check
route lifetime, attest delivery or issue a reusable permission.

## Scope

The measured driver chooses particular times, signing subsets and a single
withdrawal. Implementations must accept all transcripts permitted here,
including other timing patterns and selector changes. No future schedule
is supplied. The caller handles storage, restarts and actual forwarding.
The elapsed times, eight-height limit and 4500 ms test deadline apply
only to this laboratory exercise.
