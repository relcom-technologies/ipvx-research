# STREAM-001, bounded application records over BCP

Offline proposal for the [streams and datagrams milestone](../../docs/ipvx-roadmap.md).
It specifies a small transfer with a known length and digest. An authenticated
BCP DATA plaintext carries one record. Application code sees it only after
BCP accepts the source, path, permission, ciphertext and request hash. There is
no IP dependency or new EtherType. This is a test API, not an OS socket ABI.

## Record layout

Unsigned fields are big-endian. The fixed 72-byte header contains ASCII
`IXT1` (4), kind (1, datagram = 1 or stream = 2), reserved zero (1),
payload size (2), nonzero transfer ID (16), byte offset (8), total length
(8) and SHA-256 of the entire object (32). Exactly the declared payload
bytes follow. Cap the transfer at one billion bytes. Zero-length objects
are out of scope. Use fresh IDs within each authenticated pair of endpoints
and profile. Never reuse an ID for new contents.

- Datagrams use offset zero and carry the entire payload of at most 136 bytes.
  There is no application acknowledgement, retransmission or ordering.
  BCP remains responsible for duplicate message detection.
- Streams use aligned 128-byte chunks, with only the final chunk shorter.
  A chunk of 128 bytes plus its header fits even the 208-byte plaintext
  limit on a seven-hop BCP 0.2 path. Select a path separately for each attempt.
- The BCP message ID is SHA-256 of ASCII `IPvX/STREAM-001`, a zero byte and
  the complete record. Repeat the same bytes and message ID on retry. Always
  use a fresh BCP packet identifier and link sequence.
- Each completed BCP receipt carries the 16-byte transfer ID and 8-byte
  offset as its result. Accept it only from the intended peer and only
  after BCP verifies the original request hash and message ID. This is an
  acknowledgement of storage. Release the object only after its full digest
  matches. Store duplicate receipts consistently.

## Control model and tests

The receiver binds one authenticated source and manifest per transfer.
At most eight slots are accepted beyond the next missing offset, including
that offset. The sender starts with one slot and grows by one per window of
new acknowledgements up to eight. A timeout reduces the window to one.
The first retransmission is due at 1 s, the next after another 2 s and an
unanswered third attempt stops after another 4 s. Use a monotonic clock.
The sender cannot advance the window past an unacknowledged gap.

Suspend by retaining endpoint state and the original source. During a
pause no attempt is emitted. Resuming the same transfer retains deadlines
and retry counters. Recovery after process loss needs an authenticated
durable journal and remains open. This test model keeps objects in memory
and allocates receiver output only as contiguous bytes arrive. Large
transfers require external storage and application admission limits.

Inject loss of DATA and acknowledgements, reorder and duplicate records,
pause and resume, corrupt contents and exhaust retries. Require exact output
and digest equality without duplicate append. The local congestion model is
experimental. It has no RTT estimator, fairness result, or wide-area safety
claim. An external one-billion-byte acceptance transfer is still required.

```sh
python3 -B -m unittest discover -s experiments/stream-001 -v
```

## Local checks, 2026-12-18

The application model reassembled 1,000,000 bytes with one lost chunk, one
lost acknowledgement, reversed batches, duplicates and a pause. The output
matched byte for byte. A separate 513-byte test completed five encrypted
requests and five completed receipts over the two-hop BCP integration
harness. It used synthetic finality and no sockets. The larger transfer
did not exercise encryption or packet forwarding. Neither test represents
a live network transfer.
