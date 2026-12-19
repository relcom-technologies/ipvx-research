# INTEROP-008 · Framed file transfer plan

Record the procedure before the first integrated exchange. Move the
[local recovery test](../transfer-plan.md) to full STREAM-002 Ethernet
DATA and ACK records. Use the existing Go and Python file receivers, one
process per endpoint. Use six C99 INTEROP-007 relay instances per path
in a local supervisor. The sender and receiver retain the original
byte layouts, encryption, per-link checks and batch limits.

This experiment starts with trusted length, digest, contexts, test keys
and grants. It does not redefine the patterned IXO2 opening. All inputs
are public lab material. The supervisor uses pipes and logical time.
No network device, real authority or network address is needed.

## Four trials

Use the generator in the local recovery test with length 40,961.
Assign a distinct file to each direction. The receiver gets the length
and expected hash without the generator seed. Test both faults in each
direction in the order below. Use fresh public fixture identifiers and
random nonces. Stop the series at the first discrepancy. Retain the
failure and revise the procedure before another series.

| Sender → receiver | Seed (hex) | SHA-256 | Faults in order |
| --- | --- | --- | --- |
| Python (2) → Go (1) | `000102030405060708090a0b0c0d0e0f` | `d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e` | prefix7, final |
| Go (1) → Python (2) | `0f0e0d0c0b0a09080706050403020100` | `0c3eaa5ffd3db8a94de2a93b3823d5ee5b5a311fdfad8b223a8bd56fbe208b99` | prefix7, final |

The two configured paths run from 1 through 3, 4, 7, 13, 19, 22 to 2
and from 1 through 23, 24, 27, 33, 39, 42 to 2. Reverse both paths when
sending from 2. Allow exactly one switch to lane 1.

### Timing correction before the first integrated run

The initial draft `2f80c2400370271974ba85de6acf69e2f303dfac` used
one second for both waits. The [STREAM-003 rule](../../stream-003/README.md)
gives the receiver five seconds to verify a final file. Start both
grants at zero with an exclusive deadline of 4,000,000 microseconds.
In the final ACK case renew only lane 1 at 2,000,000 until 6,000,000
on both endpoints and all six relay instances. Lane 0 must expire.
Never revive a lapsed grant. Do not reset counters on renewal.

Use the first attempt at 1,000 µs, spacing batches by 1,000 µs.
ACKs follow one logical microsecond after DATA. Start the retry
1,000,000 µs after the interrupted intermediate attempt or 5,000,000 µs
after the final attempt. Require its ACK strictly before 2,000,000 or
7,000,000 µs respectively from the original attempt. Hold the receiver
open for a lost final ACK for up to six seconds. Test late renewals and
early retries separately. Test time is supplied by the supervisor.

Apply the loss after the seventh edge before delivery to the endpoint.
Keep all seven copies in the trace, including the withheld frame. Check
all seven Ethernet headers, hop and sequence numbers, context, link
authenticators and preservation of the sealed record. Verify end-to-end
authentication and plaintext against the specified object. Require 33
unique DATA positions and five ACKs accepted by the sender.

| Fault | Loss | DATA / ACK issued | Edge frames | Compared bytes |
| --- | --- | ---: | ---: | ---: |
| prefix7 | Last DATA of batch starting at 20,480 | 41 / 5 | 322 | 8,960 |
| final | First digest ACK at 40,961 | 34 / 6 | 280 | 1 |

Require the sender to authenticate the real reverse frame. Verify file
bytes and hash after both processes exit. Repeat the checks over the
saved traces without invoking a worker. A trace alone cannot show
whether a receiving process saw a particular frame or persisted a file.

## Negative controls

For both role assignments require rejection of a wrong expected digest,
a prior exchange's ACK, a conflicting duplicate during recovery, an
expired grant and a second timeout. Check that a control cannot complete
successfully after the rejection. Exercise relay rejection separately.
Use public synthetic objects and fresh local contexts throughout.
