# STREAM-018 · Local queue and clock contract, draft 1

This is a portable local test interface for a participant with its own
clock. It adds no network header. Run a fresh process for one already
verified opening. A trusted local caller authenticates the fixed pair
of registry headers, the opening, neighbours, path and permissions.
It owns a one-item queue. It must submit every local invalidation,
even between input and output. It may release the exact queued item
only on a successful RELEASE with the matching token. Flush and
discard on a refusal, lost process, short reply or invalid record.
A grant or timestamp from a peer has no authority here.

## Byte contract

Read standard input and write standard output. All integers are unsigned
big endian. No text, padding, count or delimiters. A request is 112 bytes.
Flush a 56-byte response immediately after each complete request,
including refusals. Continue until EOF. Exit 0 on a clean record boundary,
including empty input. Exit 1 on a partial final record, with no reply for
that fragment. Use constant memory. No clock, file or service discovery.

| Offset | Bytes | Request |
| ---: | ---: | --- |
| 0 | 4 | ASCII IXG1 |
| 4 | 1 | Operation 1 OPEN, 2 EXTEND, 3 HOLD, 4 RELEASE, 5 OBSERVE |
| 5 | 1 | Local read 0 valid, 1 unavailable, 2 revoked, 3 time untrusted |
| 6 | 2 | Reserved, zero |
| 8 | 8 | M, local monotonic nanoseconds |
| 16 | 8 | W, trusted UTC nanoseconds |
| 24 | 8 | C, packet header UTC seconds |
| 32 | 8 | L, latest header UTC seconds |
| 40 | 8 | U, proposed local expiry in microseconds from OPEN |
| 48 | 32 | S, nonzero opening scope, opaque |
| 80 | 32 | D, item token, opaque |

| Offset | Bytes | Reply |
| ---: | ---: | --- |
| 0 | 4 | ASCII IXA1 |
| 4 | 1 | Exact request operation byte even for bad inputs |
| 5 | 1 | Code below |
| 6 | 2 | Reserved, zero |
| 8 | 8 | H, current local age ceiling in microseconds from OPEN |
| 16 | 8 | E, effective expiry in the same units |
| 24 | 32 | D only on successful RELEASE, otherwise all zero |

## Ordered checks

Start empty. Apply the first applicable failure below. A refusal
erases pending state and permanently closes the instance. Return
zero H, E and token on **every** refusal, including subsequent calls.
The numeric codes and order are part of the exercise.

1. **8 CLOSED** if already closed.
2. **1 FORMAT** for wrong magic, unknown operation or read status,
   nonzero reserved field, M or W above 4,000,000,000,000,000,000,
   C or L above 4,000,000,000, C greater than L, all-zero scope,
   U nonzero outside OPEN or EXTEND, or a token of the wrong form.
   HOLD and RELEASE require a nonzero token. Other commands require
   all zero token bytes. Validate full widths before arithmetic.
3. **2 BINDING** if the first command is not OPEN, any later command
   is OPEN, or S, C or L differs from the opening. A new complete
   view needs a new authorization. The surrounding reader retains
   its elapsed-time history across openings.
4. **3 TIME** on status 3, a smaller M than previously accepted,
   a change in W−M greater than 5,000,000,000 ns in either direction
   from the first or the previous sample, or L > floor(W/10^9)+5.
5. **4 UNAVAILABLE** on status 1. **5 REVOKED** on status 2.
6. Let O be the first M. Let P be the greatest W−M so far including
   this record. Compute B = (C+1801) × 10^9 − P − O in signed
   arithmetic. **6 EXPIRED** if B ≤ 0. Otherwise compute
   H = min(190000000, floor(B/1000)). Refuse with **6 EXPIRED**
   if M−O ≥ 1000 × H or, after OPEN, M−O ≥ 1000 × previous E.
   Test the old expiry before EXTEND. Never add time by rounding up.
7. For OPEN and EXTEND, **7 GRANT** unless U is strictly greater
   than previous E (zero at OPEN), at most H, and at most
   floor((M−O)/1000)+4500000. Store E = U on success.
   For all other commands E = min(previous E,H).
8. **9 QUEUE** on HOLD when occupied or RELEASE without the exact
   held token. HOLD stores D. RELEASE consumes it. OBSERVE and
   EXTEND preserve the queue. An item cannot be released twice.

Otherwise return **0 OK** with H and E. Do not copy the token into
an OK response to HOLD. M and W may be equal to their previous
values. Only local elapsed intervals have meaning. The numerical
range allows signed 64-bit intermediates if inputs are checked
before subtraction and multiplication. Do not cast an unchecked U
to signed or multiply it before validating the limit.

## Integration boundary

For the experiment S is the alternate IXO3 context. The caller
uses SHA-256 of the exact pending Ethernet bytes as D and checks
the bytes again on release. The CLI treats these fields as opaque.
A caller must serialize its own queue, clock and state observations
with the output operation. A successful response does not attest
to the time of a later transmission. Check again if output waits.
This test adapter starts at a clean time origin. For a live reader
preserve time trust and previous clock corrections across openings
as in the [preceding profile](https://github.com/relcom-technologies/ipvx-research/blob/f8502403408a5a33cf8941306958e8085e3aea92/experiments/stream-017/profile.md).
