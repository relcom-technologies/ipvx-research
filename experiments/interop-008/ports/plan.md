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
sending from 2. Use a single grant per lane valid from zero to 4,000,000
microseconds exclusive. Require 1,000,000 logical microseconds from
the first send attempt to timeout. Allow exactly one switch to lane 1.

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
