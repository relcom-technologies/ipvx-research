# STREAM-008 · Retaining a verified file for one final ACK retry

**Proposal.** Both endpoints must select `receive7` out of band before
the [IXO3 opening](../stream-006/opening.md). The name selects receiver
behavior only. The sender keeps the [INTEROP-009 rules](../interop-009/sender.md).
There is no new wire assignment, negotiation field or change to IXB2
DATA or ACK. Keep the legacy `receive` mode and its six-second limit
unchanged. Never infer the choice from a packet.

## Why keep the receiver available longer?

A sender can lose the final digest ACK after the receiver has verified
the whole file. The [legacy timing test](../interop-008/ports/test_time.py)
places the receiver cutoff six seconds after that ACK. A complete retry
can reach the receiver just past that cutoff while the sender still has
time to accept a replacement. This proposal reserves seven seconds at
the receiver, subject to continuous authorization of the alternate path.

Use integer microseconds on each endpoint's own monotonic clock. All
upper bounds are exclusive. Neither side needs the other's timestamp.

- **Sender.** Let S be the first send of the final batch on lane 0.
  Accept its ACK only on a live lane 0 before S + 5,000,000. With an
  outstanding ACK and a live lane 1, switch once at or after S + 5,000,000
  and before S + 7,000,000. Resend the whole batch and accept the
  authenticated digest ACK strictly before S + 7,000,000, while lane 1
  remains live. Check the time after validating the ACK. A switch,
  retry or grant never moves the sender's deadlines.
- **Receiver.** Verify the file length and SHA-256 before sending the
  primary final ACK. Immediately after successful submission on lane 0,
  sample A and fix **L = A + 7,000,000**. Keep the verified file sealed.
  Let D be the current local expiry of the lane 1 grant. Permit retry
  processing only while `now < L` and `now < D`. Expiry of lane 0
  alone has no effect on lane 1.

## Receiver decisions

1. Check both bounds before processing each retry record or renewal.
   For a grant with current expiry E and proposed expiry U, require
   `now < E < U <= min(now + 4_500_000, 190_000_000)`. Update only that
   lane's expiry. No grant, partial comparison or incoming traffic
   restarts L.
2. Allow one retry on lane 1 starting exactly at
   `floor((total - 1) / 10240) * 10240`. Authenticate each DATA record
   against its lane, context, sequence, batch start, count and expected
   offset. Compare each chunk with the sealed bytes at the same offset,
   in order. Advance only the comparison cursor. Never rewrite a byte.
   Stop on any mismatch, gap, repeated chunk, wrong lane or invalid
   record. A partial match earns no ACK.
3. Only a full match through `total` permits a replacement final ACK
   with the verified digest. Recheck both bounds immediately before
   submission, including after any work to prepare the ACK. Stop if
   either bound has been reached. After successful submission on lane 1
   the receiver may finish immediately. This also applies if the first
   successful final ACK was already on lane 1.
4. At `now >= L` or `now >= D`, close locally if the file is verified
   and no retry is in progress. An unfinished comparison stops with
   an error. Neither outcome emits an ACK. No later DATA or grant can
   reactivate the session. Local completion alone gives no evidence that
   the sender received an ACK.

## Logical port model

For the proposed extension to the [INTEROP-008 ports](../interop-008/ports/README.md),
select `receive7` explicitly at receiver startup. The existing sender
and receiver exchange the 40,961-byte fixture. Only `receive7` also
accepts a 43,520-byte fixture from a simulated last hop for testing
two final chunks. The harness provisions the lanes and file metadata
directly. This model omits the IXO3 exchange.

Each command is atomic at its supplied nondecreasing `now`. Comparison,
ACK submission and clock checks within one command share that instant.
Time advances only by command. While waiting, an early `finish` fails.
Once closed, only `finish` can succeed, subject to full verification
and no partial retry. Invalid commands stop the port. The model cannot
measure processing delay, clock drift or delivery over Ethernet.

## Synthetic boundary examples

For illustration only, put both clocks on one timeline with S = 5,000
and A = 5,001. Extend lane 1 at 3,000,000 from 4,000,000 to 7,500,000.
Consider each row separately after loss of the primary final ACK.

| Time (µs) | Decision |
| ---: | --- |
| 5,005,000 | The sender may switch and retry. |
| 6,005,001 | The legacy receiver cutoff has arrived. A valid retry still fits `receive7`. |
| 7,004,999 | Last possible sender acceptance of a fully checked replacement ACK. |
| 7,005,000 | The receiver can still submit an ACK. The sender must reject it. |
| 7,005,001 | L has arrived. No retry or replacement ACK is allowed. |

The 40,961-byte fixture ends with one byte at offset 40,960. Compare
that byte before returning the digest. The second fixture ends with
two chunks at 40,960 and 42,240. Outside the port model, a
1,000,000,000-byte file ends with two 1,280-byte chunks at
999,997,440 and 999,998,720. If only the first matches before L and the
second arrives at L, stop without an ACK even when D is later.
