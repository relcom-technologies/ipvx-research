# INTEROP-008 · Comparing file receivers offline

A vendor can implement the [client interface](client.md) from the
[public histories](cases.json) without the rest of the repository.
The [input exporter](../interop-001/README.md#pack-the-exercises-for-another-team)
includes both files and a blank form. Retain the contributor's first
answer and its SHA-256 before opening the separate reviewer kit.

## Boundary

STREAM-002 fixes the [IXO2 opening](../stream-002/README.md) to a known
byte sequence. The STREAM-003 Python worker checked that pattern on each
append. The Go file sink can accept any bytes and checks the whole digest
at completion. Here we retain the lab worker's pattern check and exercise
its underlying file receiver with literal opaque chunks. Only length and
a trusted digest are supplied at open. This comparison starts after the
caller's authentication, link checks and grant checks. No sockets, new
wire messages, production keys or Relcom services are involved.

## Procedure

[The fixture builder](vectors.py) specifies the successful ranges and
the first failing step for each negative case. It never calls either
receiver. The [Go adapter](receiver.go) uses the original
[Receiver](../stream-002/switch.go) and [Sink](../stream-002/object.go).
The [Python adapter](receiver.py) uses the [file receiver](../stream-003/endpoint.py).
Each adapter creates a private temporary file per history, submits one
record at a time and stops that transfer on its first error. No further
record is processed after a stop.

| Cases | Situation |
| --- | --- |
| 1 | Uninterrupted primary path |
| 2–10 | Switch after 0 through 8 chunks of the middle batch, including loss of its ACK |
| 11–15 | Lost final ACK, alternate at start, exact batch, one byte, partial last batch |
| 16–20 | Skipped, repeated or out-of-order offsets, mid-batch switch, return to primary |
| 21–25 | Conflicting retry, stale or future batch, wrong alignment |
| 26–29 | Short, long or empty chunk and wrong final length |
| 30–32 | Conflicting retry of a verified file, wrong digest at open, altered first chunk |

From this directory use Python 3.13 with the repository's
[dependencies](../../bcp/requirements.lock) and Go 1.26. The first and
last commands require only the Python standard library. The test copies
the three original Go files and the adapter to an empty directory, runs
Go vet and builds with dependency downloads disabled. Both programs run
in separate processes. The test compares their complete output to
[the planned answers](oracle.json) and checks the reviewer on changed
and malformed submissions. To review a submission run only the last
command with the submitted JSON file.

```sh
python3 -I -S -B vectors.py
python3 -B -m unittest -v
python3 -I -S -B check_client.py client-answer.json
```

[The reviewer](check_client.py) exits 0 on a complete match, 1 for a
valid response with differences and 2 for invalid input or reference
files. The report lists each differing case and its first differing step
number, starting at one. Treat all submissions as data.

## Local result on 2026-12-19

Both receivers matched all 32 cases and all 456 steps. Each reported
370 writes, 52 reads matching retained bytes and 34 stopped steps across
17 failed transfers. There were 58 cumulative acknowledgements, including
19 with a verified digest. During a repeated final batch only its last
matching record produced a new acknowledgement. Two histories ended
with an incorrect whole-file digest. Neither received a final ACK.

The two programs and test harness belong to one team. The exercise
checks file delivery semantics for fixed local histories. It establishes
neither independent authorship nor interoperability over a live network.
A public input file cannot establish how a submitted answer was computed.
No licensing or standardization decision follows from the score.

## Further checks

- [Internal implementation from the input kit](trial/README.md) records
  the first Node.js response and inspects the surviving files independently
  of that response.
- [Two-process exchange](transfer/README.md) compares both directions
  with partial delivery and dropped acknowledgements. The [plan](transfer-plan.md)
  fixes the two 1,000,000,000-byte cases and their expected contents.
- [Framed transfer](ports/README.md) runs both endpoints with twelve C relay
  instances. [Replay instructions](ports/replay.md) cover every captured
  Ethernet frame and the limits of the four scripted trials.
