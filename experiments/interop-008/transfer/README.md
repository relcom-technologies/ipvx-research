# INTEROP-008 · Local file exchange

Run two endpoint processes and a Python supervisor on one POSIX host. In
each direction the sender streams the bytes to the opposite implementation
of the [file receiver](../client.md). Go uses the original [Receiver](../../stream-002/switch.go)
and [Sink](../../stream-002/object.go). Python uses [OpaqueReceiver](../../stream-003/endpoint.py).
All data passes through local pipes. This experiment assumes permission and
authentication have succeeded. It changes no IXO2 messages. Neither lane
labels nor scripted timeouts provide evidence of physical network failover.

## Reproduce

From the repository root use Go 1.26 and Python 3.13 with the
[project dependencies](../../../bcp/requirements.lock). The first command
tests short cases only. Each remaining command runs one 40,961-byte trial.
Append `--large` to a single trial for 1,000,000,000 bytes. Run one at a time
and allow space for the receiver file plus 128 MiB of free scratch space.
Go vet and the build each have a 120-second limit with downloads disabled.
The trial and readback have a joint 180-second limit.

```sh
python3 -B -m unittest discover -s experiments/interop-008/transfer -v
python3 -I -B experiments/interop-008/transfer/transfer.py --sender python --fault prefix7
python3 -I -B experiments/interop-008/transfer/transfer.py --sender go --fault prefix7
python3 -I -B experiments/interop-008/transfer/transfer.py --sender python --fault final
python3 -I -B experiments/interop-008/transfer/transfer.py --sender go --fault final
```

The sender receives a public test seed (`--seed`, 32 lowercase hex digits,
default `000102030405060708090a0b0c0d0e0f`). For each batch it takes
min(10,240, total − first) bytes from SHAKE256 over the decoded seed and
the four-byte big-endian starting offset. The sender makes one pass for
SHA-256 and one for transmission. The receiver opens from length and digest
alone. Its private staging file is the only full copy on disk.

## Faults and observations

The supervisor carries these local binary messages, with unsigned
big-endian integers. This is a test interface within one team.

| Message | Fields |
| --- | --- |
| Open | Total bytes (4), SHA-256 (32) |
| Batch | Lane (1), first (4), length (2), up to 10,240 literal bytes split into records of at most 1,280 |
| Receiver report | ACK ready (1), wire position (4), stored length (4), duplicate count for this batch (1), digest (32) only for final ACK |
| Sender feedback | Timeout (one zero byte) or ACK (one byte equal to 1, cumulative position in 4 bytes, digest only on completion) |

In `prefix7` the supervisor drops the eighth record of the middle batch.
The receiver reports seven stored chunks and no ACK. In `final` the
supervisor drops the first verified final ACK. Either event gives the
sender one simulated timeout. The sender must retry the full batch on
lane 1. A second timeout fails the transfer.

The supervisor checks the original stream digest, repeated bytes,
positions, duplicate and ACK counts, and the digest on every final ACK.
After both processes exit it reopens the file and checks length and SHA-256
before releasing the temporary directory. Success prints one JSON record.
Failures include wrong ACK positions, wrong file digests, missing or extra
peer output and unsuccessful exits. The two programs share an operator.
Timing, route discovery and operation by an external vendor remain untested.

## Measured on 2026-12-19

The [test plan](../transfer-plan.md) and expected object digests were
recorded in `8b584aa7b68ddafcebe0b6a1d7acb9a8d0045584`. The following
[six reports](evidence/) are the unmodified JSON outputs of revision
`10791c8759438f5662790f8b12f66e7629a9e7e9` on one arm64 macOS host
using Python 3.13.1 and Go 1.26.4. The small matrix ran first. All rows
matched the precomputed digest both in the final ACK and on disk after
the two processes exited.

| Bytes | Sender → receiver | Fault | Bytes compared again | ACKs emitted / delivered |
| ---: | --- | --- | ---: | ---: |
| [40,961](evidence/40961-python-prefix7.json) | Python → Go | prefix7 | 8,960 | 5 / 5 |
| [40,961](evidence/40961-python-final.json) | Python → Go | final | 1 | 6 / 5 |
| [40,961](evidence/40961-go-prefix7.json) | Go → Python | prefix7 | 8,960 | 5 / 5 |
| [40,961](evidence/40961-go-final.json) | Go → Python | final | 1 | 6 / 5 |
| [1,000,000,000](evidence/1000000000-python-prefix7.json) | Python → Go | prefix7 | 8,960 | 97,657 / 97,657 |
| [1,000,000,000](evidence/1000000000-go-final.json) | Go → Python | final | 2,560 | 97,658 / 97,657 |

The automated tests repeat the short runs and compare their outputs byte
for byte. They check the two recorded large reports against the plan
without regenerating gigabyte files. For a full local repeat use the
following commands after the small matrix succeeds. Compare each output
with its matching row. The temporary files and individual batch messages
are discarded. The aggregate reports cannot substitute for link captures.

```sh
python3 -I -B experiments/interop-008/transfer/transfer.py --sender python --fault prefix7 --large
python3 -I -B experiments/interop-008/transfer/transfer.py --sender go --fault final --large
```
