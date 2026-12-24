# INTEROP-008 · Framed transfer in both directions

The [Linux follow-up](linux.md) repeats this schedule over virtual
Ethernet pairs. Its [counter exercise](ethernet.md) uses a separate
set of four captures. A [third trial](relay-stop.md) stops one live
forwarding process before it can release a selected frame. A
[fourth trial](sender-clock.md) lets the sender detect a missing ACK
and retry on its own clock. The results below describe the first pipe trial.

The separate [STREAM-008 receiver proposal](../../stream-008/final-ack.md)
adds an explicit `receive7` option for offline tests of delayed final
ACKs. The original `receive` behavior and captures are unchanged.
Select `auto7` for the [receiver's elapsed clock](../../stream-011/README.md).
[STREAM-012](../../stream-012/README.md) pairs that receiver with
the `auto` sender. The sender now commits an ACK only if its attempt
and grant are still live after validation.

The [procedure](plan.md) was fixed at
`ac754d9602758bbbfe560eba66ec602dc5011531` before the first run.
It records the earlier timing correction. The first run on 2026-12-19
used `ed55c7a6b510476f53eaabc8431af847f249677e` on macOS arm64 with
Go 1.26.4, Python 3.13.1 and Apple Clang 21.0.0. All four exchanges
completed on that attempt. [Results](evidence/results.json) bind each
capture to a public label, frame counts and the digest of a reopened file.

## What crossed the endpoints

A Go process at node 1 and a Python process at node 2 each sent a distinct
40,961-byte object. The receiver got the length and digest in advance.
It authenticated the incoming IXB2 DATA, stored the stream, and generated
its own IXB2 ACK. The original sender checked the returning frame. A local
supervisor relayed complete Ethernet frames over pipes, calling six C99
[relay instances](../../interop-007/relay.md) per path in its own process.
The two paths have disjoint intermediate nodes. Both directions use the
same [wire layout](../../stream-002/README.md).

| Withheld at destination on first path | Directions | DATA + ACK per direction | Frames per direction | Bytes compared on retry |
| --- | ---: | ---: | ---: | ---: |
| Eighth chunk starting at byte 29,440 | 2 | 41 + 5 | 322 | 8,960 |
| First final digest ACK | 2 | 34 + 6 | 280 | 1 |

All four transfers ended with five accepted ACKs and 33 unique DATA
positions each. The 172 groups required 1,032 C forwarding operations.
The 1,204 frames contain 1,457,778 Ethernet bytes excluding PCAP headers.
In the first scenario seven retained chunks matched on the alternate path.
In the second, only the alternate grant was extended during the five-second
wait. The primary had expired by the retry. These times are simulated.
Both processes exited before the supervisor checked the stored bytes.

## Reproduce

See the [implementer instructions](replay.md) for all ten public inputs
and the interpretation of a withheld frame. A separate agent on the same
team received those inputs alone from a staging export and wrote
[an offline Node.js replay](replay.cjs). Its [first answer](first-result.json)
on Node.js 22.20.0 matched all four summaries. It checked the frames and
reconstructed both files in memory. An additional run produced identical
output. Both a truncated capture and a changed frame failed replay.

Run from the repository root. Node uses built-in modules only. Python
requires the [BCP dependencies](../../../bcp/requirements.lock).
New trials also require Go 1.26, a C99 compiler and OpenSSL 3 headers
and library. Supply an unused output path. Fresh labels and nonces
change PCAP hashes. The expected content and counts stay fixed.

```sh
p=experiments/interop-008/ports
out=$(mktemp -d)
node "$p/replay.cjs" "$p/evidence" > "$out/replay.json"
cmp "$p/first-result.json" "$out/replay.json"
python3 -I -B "$p/check_frames.py" "$p/evidence"
python3 -I -B "$p/exercise.py" "$out/new"
node "$p/replay.cjs" "$out/new"
python3 -B -m unittest discover -s "$p" -v
```

Tests cover integrity failures, conflicting retained data, an ACK from a
different exchange, wrong digests, renewal and expiry, rollback of time,
second timeouts, strict deadlines and isolation of a failed relay lane.

After review, new trials start the two processes in separate working
directories and check their contents on completion. Both still run under
one account. Each attempt logs its label to `attempts.jsonl` before
startup. An exception during exchange leaves the accumulated complete
groups in a `.partial` file. A successful per-case check promotes that
file to `.pcap`. A forced failure during the second exchange tests that
the first trace and both labels survive. This cannot preserve unsaved
groups after abrupt process termination. The Python verifier also
rejects duplicate metadata fields and non-integer counts. These changes
leave the four original captures and first replay untouched.

## Limits

The original two processes shared a temporary working directory and ran
under one account. The supervisor supplied public fixtures, metadata,
time and grants. All recorded frames are synthetic. Loss occurred after
the last recorded edge. A capture cannot establish non-delivery, grant
renewal or disk persistence. This trial does not exercise a network
interface, an independently operated relay or admission. The patterned
IXO2 opening remains unchanged. The earlier [billion-byte exchanges](../transfer/README.md)
used local application records. The four complete captures here cover
only the smaller objects. This optional replay adds no scored case to
the [vendor kit](../../interop-001/README.md).
