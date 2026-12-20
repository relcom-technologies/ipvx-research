# BOOTSTRAP-010 · Portable relay reader exercise

Use the attached BOOTSTRAP-009 assembly.md for the byte definitions of
IXP3, Ethernet, IXU2, IXB1, keys, masks, name proofs, registry, bodies and
signatures. This exercise consumes only updates. There is no enrollment
input or PCAP. A trusted local caller commissions the device pins,
authenticates the local clock bounds and owns one pending BCP packet.
The reader compares permissions at admission and release. It never
transmits anything. No network service, private key or special account
is needed. Treat every input as a fresh deployment.

## Binary interface, version 1

Run with no arguments. Consume a complete binary file on stdin, at most
16384 octets. No padding. Integers are unsigned and big-endian.

- Header of 319 bytes. ASCII IXR1, 312 bytes of local pins, one octet
  each for relay (3 or 4), source of the queued DATA (1 or 2), and
  event count (2 through 12). The destination is 3 minus source.
- Each event has a one-byte opcode, two-byte lower and upper UTC offsets
  in milliseconds since 2000000000 UTC seconds, a two-byte frame length
  and exactly that many frame bytes. Both bounds are in 0..12000,
  lower <= upper. Both must be nondecreasing across all events.
  The clock interval is closed. No clock reads by the program.
- First event is HOLD (1), bounds both zero, carrying a full H1 update.
  The final event is CHECK (3), carrying no bytes. Other events are
  UPDATE (2), each carrying one H1 or H2 frame. No trailing input.

Validate the complete file before writing anything. Reject any malformed
input, failed signature, wrong pins, invalid proof, wrong role, untrusted
ordering or other rule violation by writing nothing to stdout, writing
exactly REJECT followed by LF to stderr and exiting 1. On success exit 0,
write nothing to stderr and return exactly four octets on stdout as
described below. The output is a test verdict, never a reusable permit.

## Validation and state

Check all local constraints in assembly.md, including the eight distinct
nonzero 32-byte entries and the twelve distinct public keys. Every frame
must have the exact expected Ethernet addresses from issuer 5 to this
relay and match its slot. Check the four device key pairs against their
respective pins. Reconstruct both proofs, the registry commitment and all
body bytes. Verify all indicated Ed25519 signatures. H1 always uses mask
15 (1003 bytes). H2 uses any three of four witnesses (939 bytes) with
withdrawal selector 1 or 2 independent of the queued source. H2 refers
to the identity of the initial H1. An H2 event requires upper >= 4000.

One exception for a recoverable missing proof byte. An H2 frame of length
938 is accepted only if it matches all but the last octet of a valid H2.
Check every supplied byte including signatures and proof prefix. Remember
the verified H2 identity even while waiting for complete support. At the
first H2, change the highest height to 2. If that first H2 is incomplete
disable use until a complete matching H2 arrives. A later partial duplicate
does not destroy already verified complete support for the same identity.
A different valid H2 identity in the same file is a fatal conflict. A
different signing subset for the same identity is permitted. Every H1
after H2 counts as a refused rollback. Validate it fully, increment the
counter, keep the current H2 and continue. No duplicate extends a deadline.

## Reply

1. Highest verified height, 1 or 2.
2. Count of H1 frames refused after reaching H2.
3. Decision for the original queued item using the final CHECK bounds.
   Use the first applicable condition below.
4. Fresh-admission mask at CHECK, independent of the queued item. Return
   zero for decisions 2 and 3. Otherwise set bit 0 for 1 to 2, bit 1 for
   2 to 1 and no other bits. Both are allowed on H1. On H2 remove only
   the direction matching its withdrawal selector.

| Octet 3 | Decision |
| ---: | --- |
| 3 | UNAVAILABLE if H2 support is incomplete or lower is earlier than the current signed timestamp |
| 2 | EXPIRED if upper is at or beyond the current signed timestamp plus 4500 ms |
| 1 | STALE if the height changed, even for an item still permitted under the newer policy |
| 0 | SEND if the exact held H1 binding is still current |

The signed timestamp offsets are 0 and 4000 ms. Expiry never slides on
receipt. This candidate intentionally stops earlier when clock uncertainty
straddles a deadline. An authority that cannot provide defensible time
bounds must withhold permission outside this exercise.
