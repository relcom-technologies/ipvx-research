# INTEROP-008 · Replaying the framed port trial

This optional exercise is for implementers of a client or a forwarding
device. Process the four local PCAP files and compare your observations
with [the recorded summaries](evidence/results.json). No account, secret,
live traffic, local clock, Git checkout or reference program is needed.
All cryptographic inputs are **public test vectors** and must never be
used to secure real data. Every file contains synthetic content.

## Inputs and recorded boundary

The supervisor recorded complete Ethernet frames at each logical edge
from two endpoint processes and six [INTEROP-007 relays](../../interop-007/relay.md)
per lane. It supplied grants, file metadata and keys locally. The first
packet of each group came from an endpoint. Every subsequent copy came
from the next relay. The PCAP times are **modelled microseconds**. The
trace begins after admission and omits the control interface. No claim
of physical links, timing measurements or live grants follows.

| PCAP | Sender | Missing at application boundary |
| --- | --- | --- |
| [python-prefix7](evidence/python-prefix7.pcap) | 2 | DATA at offset 29,440 on lane 0 |
| [python-final](evidence/python-final.pcap) | 2 | Final ACK on lane 0 |
| [go-prefix7](evidence/go-prefix7.pcap) | 1 | DATA at offset 29,440 on lane 0 |
| [go-final](evidence/go-final.pcap) | 1 | Final ACK on lane 0 |

Use the label in the row with the matching sender language and fault.
Verify the SHA-256 of the entire file against `trace.pcap_sha256`.
Use classic little-endian PCAP 2.4, microsecond precision, zero zone
and accuracy fields, snap length 1514 and Ethernet link type 1. Each
packet has equal captured and original lengths. No FCS is included.

## Reconstruct the public fixtures

1. Lane 0 in forward node order is 1, 3, 4, 7, 13, 19, 22, 2. Lane 1 is
   1, 23, 24, 27, 33, 39, 42, 2. Reverse both lists if node 2 sends.
   Number each lane's seven edges from index zero in DATA order.
2. Each 32-byte fixture value is SHA-256 of ASCII `IPvX INTEROP-008 ports`,
   one zero byte, the 16 decoded bytes of `label`, one unsigned lane byte
   (0 or 1) and one unsigned role byte. Role 0 gives the context. For
   edge i, role 1+i gives its DATA link key, 8+i the ACK link key on that
   edge in the opposite direction. Roles 15 and 16 give the endpoint
   DATA and ACK keys for this lane. These rules supply public fixtures
   in place of session provisioning. They define no new key agreement.
3. For Python use hex seed `000102030405060708090a0b0c0d0e0f`. For Go
   use `0f0e0d0c0b0a09080706050403020100`. The two files are 40,961 bytes
   each. For each batch start B in 0, 10,240, 20,480, 30,720, 40,960,
   take min(10,240, 40,961 − B) bytes from SHAKE256 over the decoded
   seed and B as four unsigned big-endian bytes. Concatenate in order.
   The receiver was given only the length and expected SHA-256 of the
   object. This replaces the fixed pattern for this application test only.
   The IXO2 opening remains outside the experiment.

## Check the records

Follow the [STREAM-002 wire format](../../stream-002/README.md) for IXB2
with EtherType 0x88B6. Each node n uses MAC address 02:00:00:00:00:nn
where nn is the node number as one byte. Each group consists of seven
frames, with hop 0 through 6 in travel order. Reverse the travel order
for ACK. Each directed edge maintains its own sequence starting at 1.
Check the DATA or ACK type, exact context, batch count, start, offset,
length and HMAC-SHA256 at every edge. Only addresses, hop, per-link
sequence and HMAC may change. Check that the entire sealed payload is
identical across all seven frames.

Verify AES-256-GCM using the direction's endpoint key, the 12-byte
nonce following the 64-byte IXB2 header and the 16-byte tag before the
link HMAC. Associated data consists of header bytes 0–4 followed by
6–55 inclusive. Check nonce uniqueness per endpoint key across issued
groups. Compare each opened DATA with the specified source range.
The ACK plaintext is empty except when its cumulative offset is 40,961,
when it must be the 32-byte file digest. Never count multiple copies of
one group as independent payload.

## Reconstruct the decisions

Apply the [client rules](../client.md) to DATA delivered after the seventh
edge. The supervisor withheld the specified record at that boundary, so
the trace **includes** its seven copies. Interpret these losses using
the supplied schedule. The captures alone cannot prove non-delivery.

- Start at 1,000 µs on lane 0. All DATA of an attempt share its timestamp.
  Any corresponding ACK follows one microsecond later. After each accepted
  ACK the next batch starts 1,000 µs after that batch's send attempt.
- Both grants begin at zero and end at 4,000,000 µs exclusive. For
  `prefix7`, expect no ACK for the partial batch. At 1,003,000 µs
  the sender starts that entire batch again on lane 1. Check that all
  seven retained chunks match. Continue only on lane 1.
- For `final`, renew only lane 1 at 2,000,000 µs to an exclusive end
  of 6,000,000 µs. Expect the sender to repeat the last batch on lane 1
  at 5,005,000 µs. The receiver must compare the last byte before it
  issues another digest ACK. No expired grant can be renewed.
- Account separately for issued ACKs and ACKs delivered to the sender.
  Record batch starts, wire and file positions, unique bytes, compared
  bytes and digest. Compare the DATA and ACK group counts, total frame
  count and sum of Ethernet octets excluding PCAP headers. Check that
  no record remains after completion. The reported post-close digest
  requires a separate observation of storage.

Preserve your first results and any differences before comparing them
with the supplied summaries. The checks are open book. No independent
authorship, implementation rights or release approval follow from them.
