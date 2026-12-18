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
and retry counters. [STACK-003](../stack-003/README.md) exercises process
recovery with an authenticated journal. The in-memory model keeps objects in RAM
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

An initial CI run stopped with `TIME_UNTRUSTED` during the handshake.
The host measured a real read duration while the fixture advanced by
100 ms per operation. A local 125 ms read reproduced the failure. The
stream and NET-001-L test harnesses now add scheduled ticks to host
monotonic time. The regression test also submits an older clock reading
and requires rejection. The runtime and its deadlines are unchanged.

## Disk endpoints and one-billion-byte exercise

On Linux and macOS, admit a trusted read-only regular file and an output in
a locally chosen directory owned by the process user with mode 0700. Reserve
disk space and enforce local quotas before admission. Keep the directory
private and its ancestors stable. No remote field supplies a path. Sender
and receiver use the original records and receipts. The sender indexes
one SHA-256 per 65,536 bytes, caches one page and checks each newly loaded
page. Cached data retain their original bytes. A changed page on reload
terminates the transfer.

The receiver stages the contiguous prefix in a private file and checks
duplicates against stored bytes. Early receipts cover only this running
process. On completion, flush, sync, read back and verify the whole file,
create the destination with an exclusive hard link and sync the directory.
No final acknowledgement is returned on any error. If directory sync
fails after linking, a verified file may already be visible. Inspect that
outcome before any new transfer. Normal context exit removes the staging
name, including on interruption. Process death can leave a private stage.
Use the separate STACK-003 procedure for a restart test.

Run the full application exercise with at least 3.1 GB free in a local
temporary filesystem. It generates exactly 1,000,000,000 bytes by repeating
0 through 250, reverses each batch, drops DATA at byte 1152, suppresses the
receipt at the aligned midpoint and pauses for 1,100 logical milliseconds.
Require two retries with unchanged message IDs, at most eight outstanding
positions and seven buffered gaps, exact file size and equal SHA-256 values
after reopening the output. The timer covers the record loop through final
receipt, including sealing. Peak RSS covers the whole Python process.
Neither measures BCP or network performance. The unit suite uses a smaller
object across page boundaries and tests encrypted records separately.

```sh
python3 -B experiments/stream-001/file_exercise.py
```

### Observed on 2026-12-18

The [local result](file-result.json) at revision
`9f1779d7c313dd1a3963d3f0c0470a41a5aa4a5c` covers 7,812,500 chunks,
7,812,502 attempts, eight in flight at peak and seven pending at peak.
The source index used 488,288 bytes. Peak process RSS was 23,429,120
bytes on arm64 macOS with Python 3.13.1. The loop took 36.039 s.
The source, reopened destination and separate OpenSSL digest of the
generated sequence all matched SHA-256
`92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e`.
CI checks the report arithmetic and the reduced exercise. The full run
used one local process with no encryption, relay, sockets or registry.
