# STREAM-011 · The receiver keeps its own retry deadline

Both ports acknowledged a matching two-chunk retry more than six
seconds after submitting the first final ACK. Both closed by themselves
on silence. A stalled second chunk led to an error and no retry ACK.
These eight observations use local elapsed time in separate processes.

## Interface

The [plan](plan.md) was fixed at
`fab1fec479760de854737662cb653a2fb42bafbc`.
The [runner](run.py) used revision
`5e79360c7790878f999c5b7719dc3fb836645b8a`.
See [build details and hashes](build.json). All files and test keys
can be reconstructed from public data. Use the existing
[port configuration](../interop-008/ports/README.md) with a fresh
label. `go` denotes the receiver at node 1 and uses the Python source
fixture. `python` denotes the receiver at node 2 and uses the Go source
fixture. The sender is simulated by the adjacent hop in these trials.

Select `auto7` on [Go](../interop-008/ports/peer.go) or
[Python](../interop-008/ports/peer.py) at startup. The mode implements
[the seven-second proposal](../stream-008/final-ack.md) behind a local
pipe. It accepts both supported test lengths. This series uses 43,520
bytes. Initialize as for `receive7`, wait for `{"ready":true}`, then
send `{"op":"start"}` once. The receiver starts its own monotonic
clock and sends no start reply. Use one JSON object per line, at most
65,536 bytes including the newline. Send no timestamp, finish or timeout.

| Operation | Inputs after start | Reply or event |
| --- | --- | --- |
| data | lane and frames, exactly one complete hex frame | data with lane, at, comparison cursor p, stored length f, duplicate count matches and hex ack or empty string |
| sealed | Automatic after submitting the primary final ACK | at = A, limit = A + 7,000,000 |
| grant | lane 1, until in receiver microseconds | granted with lane, at and until |
| closed | Automatic on completion or expiry | at, reason (retry, limit or grant), partial |
| Terminal | None | done true on success, error STOP on failure |

All upper bounds are exclusive. Both ports check time before comparing
the record and again after preparing the response. A partial input line
cannot suppress the local deadline. An unfinished comparison at expiry
emits a closed event followed by STOP. The driver keeps input open until
process exit. It drains output so this test excludes blocked output.
The initial transfer remains bounded by the available grants.

## Observations

The times below use the receiver's clock in microseconds. The close time
records local completion of the retry or a timer wakeup. The time
remaining for a sender to accept an ACK would require a separate clock.

| Receiver and record | A | Earlier bound | Close | Alternate ACK | Exit |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Go retry](evidence/go-retry.json) | 19,564 | 7,019,564 | 6,427,830 | 1 | 0 |
| [Go quiet](evidence/go-quiet.json) | 14,080 | 7,014,080 | 7,014,319 | 0 | 0 |
| [Go grant](evidence/go-grant.json) | 14,359 | 4,000,000 | 4,002,102 | 0 | 0 |
| [Go partial](evidence/go-partial.json) | 11,363 | 6,700,000 | 6,702,073 | 0 | 1 |
| [Python retry](evidence/python-retry.json) | 1,921 | 7,001,921 | 6,411,952 | 1 | 0 |
| [Python quiet](evidence/python-quiet.json) | 2,372 | 7,002,372 | 7,009,655 | 0 | 0 |
| [Python grant](evidence/python-grant.json) | 2,198 | 4,000,000 | 4,010,090 | 0 | 0 |
| [Python partial](evidence/python-partial.json) | 2,255 | 6,700,000 | 6,705,043 | 0 | 1 |

The Go and Python receivers closed after the replacement ACK at
A + 6,408,266 and A + 6,410,031 µs respectively. In both partial
cases the cursor reached 42,240 and the stored length stayed 43,520.
The observer then wrote an unterminated command. Both receivers woke
after the alternate grant expired. The two status 1 exits are the
planned incomplete comparisons. Across all six timed closures the
wake delay ranged from 239 to 10,090 µs. A late wakeup never extends
the interval in which the receiver can send an ACK.

All eight reopened files matched the original bytes with SHA-256
`2446de973e7239408044098be9f9db51957ee121ce17058b17765dfbd6c92f6f`.
The [offline checker](audit11.py) consumed 278 DATA and 42 ACK frames.
It authenticates the original nonces, headers, payload and file digest,
checks each cursor and compares the observer and receiver clocks.
Each event stores its direction, elapsed observer microseconds and
payload. A `fragment` is the incomplete command without a newline.
The records rely on the operator's reported times, exit and readback.

## Reproduce

From the repository root use Python 3.13 with
[the pinned dependencies](../../bcp/requirements.lock) and Go 1.26.
The first three commands check stored evidence and simulated edge
cases, including expiry during reply preparation.

```sh
python3 -I -S -B experiments/stream-011/build.py
python3 -B -m unittest discover -s experiments/stream-011 -v
python3 -I -B experiments/stream-011/audit11.py experiments/stream-011/evidence/go-partial.json
```

For new elapsed-time observations on a POSIX host, give the runner a
new directory name. It creates private temporary files, checks each
record before continuing, and stops on a discrepancy.

```sh
python3 -I -B experiments/stream-011/run.py "$(mktemp -d)/series"
```

Labels, ciphertexts and timings will differ. These trials use one
operator, one machine and provisioned metadata. No registry update,
network traversal, lost relay, independent vendor or actual sender
participated. The recorded delays do not predict production performance.
