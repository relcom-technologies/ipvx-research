# STREAM-004 · Withdrawing permission during an active transfer

## Procedure fixed before measurements

Test whether a signed change reaches every selected worker over the
native links and prevents a previously admitted DATA batch or ACK from
leaving a relay. Keep both paths up. Distinguish an explicit decision
from expiry, a failed link and a missing acknowledgement. Measure the
interval from the start of **local synthetic issuance** to first refusal.
There is no submission to a public chain or finality measurement.

Use the [STREAM-003](../stream-003/README.md) private Linux ARM64 lab.
Use 42 logical nodes, 52 veth pairs, the synthetic ROUTE-003 registry,
52 BCP 0.2 sessions, twelve alternatives, two seven-hop openings and
14 separate workers. Keep node 1 on Go, node 2 on Python and all relays
on Go. Use the same 40,961-byte object, AES-GCM records, per-link
authentication, grant bounds, unprivileged processing and full captures.
Keep the registry authority, test keys, trust provisioning and step
scheduler under one operator. Do not use any external network, real
credential or host mount. Use a disposable read-only container per trial,
at most 4 CPUs, 512 MiB memory, 192 tasks, 96 MiB of temporary filesystems
and 75 seconds. Remove the private interfaces after each case.

1. For sources 1 then 2, test active lanes 0 then 1. On each lane hold
   DATA then ACK. For each combination issue `keep`, `data`, then `ack`.
   These are 24 separate trials with fresh BCP openings and signatures.
   Keep the initial packet checkpoint fixed. Check both DATA and ACK
   rights on both routes before proceeding. Give all workers a signed
   initial projection of the two connection records. Refresh the two
   routes once and use the earlier of the two grant deadlines. Require
   all traffic and challenges to finish before that deadline.
2. Transfer the first 10,240 bytes on lane 0 and the next 10,240 bytes
   on the selected lane. Send a third batch on that lane. At its middle
   relay (7 or 27), authenticate and queue either all eight DATA frames
   before forwarding, or the reverse ACK after the receiver has written
   that batch. Use a deliberate scheduling barrier to make the pending
   work and ordering reproducible. No silent loss, timeout or link cut.
3. Start the issuance clock only after the hold. Produce a new synthetic
   latest checkpoint and signed revision. Keep both connections active
   or withdraw only the forward or only the reverse rule as specified.
   Check the new state with BCP admission and validate the projection
   before handing the signed bytes to the source. Send the revision over
   Ethernet from the source along lane 0 and then lane 1. Each worker
   authenticates its own first observation. Forward the notice as control
   traffic even when data permission has just ended. The receiver checks
   the second copy without applying a second transition.
4. Ask each participant to try the signed old revision again. Reject it
   without altering either the installed generation or decision. Record
   the first observation at every worker and each permission check. Then
   explicitly attempt to release the held batch or ACK. Under either
   withdrawal require refusal at the holding relay and fresh attempts at
   the sender to fail on **both** routes. Require observation by all
   14 participants and rejection of the held traffic and both attempts
   within **500 ms** of issuance. Do not count disabled traffic as proof
   without a recorded refusal. Check no further bulk frame was transmitted.
   Expect the sender to have confirmed 20,480 bytes. Reopen and verify
   exactly 20,480 bytes at the receiver for held DATA, 30,720 for held
   ACK. No valid completion or final digest ACK may be claimed.
5. Under `keep`, require the same distribution, old-revision rejection
   and access checks within 500 ms. Release the queue and finish all
   five batches on the same connection. Require the final ACK with
   matching digest, and a separate read of the entire file. In every
   case compare the observed bytes and phases to the signed rights and
   the per-hop captures, both endpoint logs, link digests, Linux counts
   and zero reported drops. Stop at the first discrepancy. Retain the
   failure and commit an amended procedure before retrying.

The barrier bounds and measurements apply to a scheduled transfer on
one host. They do not measure free-running packet races, simultaneous
flows, host clock skew, independent operators, a partitioned control
path or real registry latency.

## Wire contract for a separate implementation

Use the [STREAM-002 OPEN and bulk formats](../stream-002/README.md#opening-and-renewal)
and [STREAM-003 grant checks](../stream-003/README.md#worker-deadline-check-after-the-trials).
This experimental profile adds one signed record type. All integers on
the wire are unsigned big-endian. `H` means SHA-256, `||` concatenates
bytes, labels are ASCII and `NUL` is one zero octet. Hash fields
contain raw bytes. The issuer seed is public test material. Anyone
can generate these fixtures.

### State and issuance

Start with `nodes`, `edges` and `connections` from the
[ROUTE-003 fixture](../route-003/evidence/inputs.json). Ignore its
later changes. Sort nodes by numeric `nft` and each other table by
`rule`, all ascending. Convert each row to an array of values in the
following order.

| Table | Fields in order |
| --- | --- |
| nodes | nft, owner, epoch, signing_key, encryption_key, status, roles |
| edges | rule, source, destination, version, source_epoch, destination_epoch, cost, max_ciphertext, traffic_mask, status |
| connections | rule, source, destination, version, source_epoch, destination_epoch, traffic_mask, max_hops, max_ciphertext, status, allowed_edges |

Hash the ASCII JSON array `[nodes,edges,connections]` of these row
arrays with no whitespace or trailing newline. Encode integers as
decimal numbers, byte strings as lowercase hex strings without prefixes
and `allowed_edges` as a sorted ascending array of those strings.
Call this hash the state root.

Let `P = H("IPvX/ROUTE-003/profile")`. A checkpoint is
`number:u64 || block_hash:32 || root:32 || 2000000000:u64`, with byte
lengths for hashes. The packet checkpoint C stays at number 1 with
the initial root and block hash `H(P || C.root)`. Initially the latest
checkpoint L equals C. For revision 2, change only the connection
indicated below in the latest view. Recompute the root even for
`keep`. Set L to number 2 with block hash `H(C.block_hash || L.root)`.

For source s in {1, 2}, DATA runs from s to 3−s and ACK in reverse.
The rule ID from a to b is
`H("IPvX/ROUTE-003/connection/" || decimal(a) || "/" || decimal(b))`
with unpadded IDs. Each cell below gives both the version and the
status of the corresponding connection. Value 1 means active and
2 withdrawn.

| Revision | Mode | DATA | ACK |
| --- | --- | --- | --- |
| 1 | base | 1 | 1 |
| 2 | keep | 1 | 1 |
| 2 | data | 2 | 1 |
| 2 | ack | 1 | 2 |

At issuance and full replay, check the BCP state view and both paths
with the original rule version 1, seven hops, traffic classes 0 and
1 and ciphertext sizes 1308 and 60 for DATA and ACK respectively.
Require admission for each active direction and `POLICY_DENIED` for
each withdrawal. Workers trust the signed projection of those rules.
They receive no proof of inclusion in the state root.

### Signed record

Use exactly 415 bytes. Offsets start at the magic and include both ends.

| Bytes | Field |
| --- | --- |
| 0–3 | `IXR4` |
| 4–35 | P |
| 36–115 | C |
| 116 | Source s |
| 117–148 | Primary OPEN context |
| 149–180 | Alternate OPEN context |
| 181–188 | Revision, equal to L.number |
| 189–268 | L |
| 269–309 | DATA rule ID (32), version (8), status (1) |
| 310–350 | ACK rule ID (32), version (8), status (1) |
| 351–414 | Ed25519 signature |

Sign `"IPvX/STREAM-004/revision" || NUL || bytes[0..350]` using
Ed25519 with seed `H("IPvX/STREAM-004/issuer")`. Provision the public key
`843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e`,
C, source and ordered pair of distinct nonzero OPEN contexts locally.

Start closed at revision 0. Install revision 1 locally before any bulk
traffic. Accept only the next revision in the table after checking the
signature, pinned fields, rule IDs, version/status pairs and checkpoint
formats and hashes. Require nonzero roots, L identical to C at revision
1, and equal roots at revision 2 exactly for `keep`. Reject any invalid,
stale or conflicting record without changing state. Allow bulk traffic
only while both directions are active and the grant is live.

### Ethernet notice and ordering

The source installs revision 2 locally and sends the identical signed
bytes down lane 0 then lane 1 in the DATA direction. Each frame is
exactly 461 bytes without FCS. Use the [bulk Ethernet addresses and
directed link key](../stream-002/README.md#bulk-frame), EtherType
`0x88b6`, then the signed record and a 32-byte HMAC-SHA256 over bytes
0–428 of the frame. Check the ingress port, neighbour, grant, length,
magic and MAC before using the record. Each relay installs it once
and replaces only the Ethernet header and MAC, even after withdrawal.
The receiver authenticates the copy from lane 1 under its own ingress
key and requires a byte-identical signed record without reinstalling it.

A notice carries no sequence field. Count it once on each traversed
directed link, including in the link digest over successive
`length:u16 || frame` pairs. Each next `IXB2` sequence equals one plus
the number of prior bulk and notice frames in that direction. Recheck
permission when releasing queued traffic. If allowed, use the current
outgoing sequence. Otherwise discard the queue and refuse further DATA
and ACK on both lanes.

### Codec vectors

For source 1 substitute contexts `H(0x00)` and `H(0x01)`, each hashing
one octet. For the frame vector only, send the `ack` record from node 1
to node 3 with link key `0x83` repeated 32 times.

| Input | SHA-256 |
| --- | --- |
| 415-byte base | `1f55515a8db047086f1df198167c50a55aa7e52fb39d92f9fc3d177a50057cf9` |
| 415-byte keep | `b807526929aa1ccc47b21443f3eb9c5eebd368bef59705c1c7d75bf8c8f64295` |
| 415-byte data | `1983ebfb8965f3a97885f853460f1e9ef667b8e1d9870034f6db9573e3e71f5b` |
| 415-byte ack | `48973085f4380dc661635763a8b51b2e79980e3386c18d5c648df19fcb7cc8c3` |
| 461-byte frame | `168bd3fcb63de71b7af3e91369618762bd778d3bbe1c6d998712615dff5b9245` |
