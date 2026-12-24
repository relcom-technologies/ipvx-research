# STREAM-019 · Multiple batches before the next reply barrier

## Scope and hypothesis

Starting point [STREAM-007](../stream-007/plan.md) sends at most eight
1,280-byte DATA chunks before waiting for one authenticated ACK. A
1,000,000,000-byte object needs 97,657 such replies. Even ignoring
serialization, setup and recovery, one outstanding batch would require
less than 1.823 ms per batch to fit the 178 s driver limit.

Keep the existing IXB2 format, one ACK per batch, and ordered receipt.
Vary only the number of unconfirmed batches in a group (1, 16 or 32).
Test the tradeoff between a larger outstanding prefix and fewer waits.
This is a proposal for a bounded local exercise. It does not negotiate
a new maximum, change the existing protocol or authorize a deployment.

## Fixture and clock

One offline process, no sockets, a new private destination per case.
Use the published STREAM-007 generator, distinct fresh route contexts
and fresh keys per direction and per link. The destination gets a digest
and length and never uses the seed. Paths are source 1 or 2 through
relay 3 or 4 to the other endpoint. Preconfigure both permissions at
age zero. No fresh opening or reauthorization occurs on a path change.
Use a separate STREAM-018 gate for each local role on each path.
Schedule successful local renewals every 3 s, extending up to the
smaller of current age plus 4.5 s and the original age limit of 190 s.
No actual registry, independent time source, BCP discovery or issuer.
Test prepared permissions only.

Start at age zero. Give each group one *modelled* wait of 1,000 or
25,000 microseconds plus serialization. Use a single shared 250 Mbit/s
budget. For each DATA and ACK Ethernet frame charge once for its
length in bytes times eight divided by 250, rounded up separately to a
whole microsecond. Include the 138-byte framing cost and final 32-byte
digest. This is a conservative reservation for one bottleneck including
any abandoned tail, without Ethernet preambles, gaps, FCS, control or
other hops. These inputs are synthetic. Do not equate elapsed CPU or
wall time, SSH performance or a real inter-site delay with this schedule.

Before each group, refuse it if the full scheduled cost reaches or
exceeds 178,000,000 microseconds. Include a 1 s wait for a missing
reply only after a failed group. Stop if that wait exhausts the guard.
Check the normal gate on every output. Enqueue all first-hop DATA at
group start, process the relay and recipient after serialization and
check replies at group end. With no failure, width 32 should fit the
long schedule for a billion bytes. Widths 1 and 16 should miss it.
All three should fit the short schedule.

## Cases and checks

Use a 706,561-byte object (69 full batches and one byte) for both
directions, each width, both waits and all five cases. Also check the
published 40,961-byte object and the single-byte boundary. For the
large test use 1,000,000,000 bytes, both directions, all widths and the
two waits. Include normal completion and relay loss. Run large trials
only where there is room for a temporary destination. Do not retain it.

- Control. Accept exactly the contiguous object. Reopen, check the
  digest and authenticate it in the final ACK before success.
- Loss. Select the group containing the middle byte and stop its
  primary relay after it holds the eighth DATA chunk of the first batch.
  Discard outstanding frames. After timeout, use only the alternate
  from the first unconfirmed offset with fresh path sequence numbers.
  Check exactly 8,960 repeated bytes against the stored prefix.
- Withdrawal and unavailability. At that same HOLD inject a local
  revocation or unavailable read at RELEASE. Require the exact refusal,
  no onward release of the item, no later output and no fallback.
  Count the outstanding bytes that had already left the source.
- Lost final ACK. Discard the last primary ACK at the relay. Keep
  earlier confirmed progress. Repeat only the final batch on the
  alternate. Check all repeated bytes and the final digest.

Record scheduled time, outcome, peak outstanding bytes, sender,
relay and receipt counts, accepted and confirmed prefixes, repeats,
renewals and the digest when available. Compare with a separately
written arithmetic checker. Preserve failures and distinguish local
elapsed time from charged time. A timeout is a finding, never a successful
transfer. This fixture cannot establish actual link performance,
process independence, native inter-site delivery or propagation of a
withdrawal to a participant that did not learn of it.
