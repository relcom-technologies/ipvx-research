# STREAM-012 · Recovery with separate endpoint clocks

All six 40,961-byte transfers completed after a relay process stopped.
With the final retry held for the receiving application, the Python and
Go senders accepted the replacement digest 6.216875 and 6.233448 seconds
after their first attempt at the final batch. The receiving ports used
the [fixed window](../stream-008/final-ack.md) on their own clocks.

## What changed

The earlier [sender trial](../interop-008/ports/sender-clock.md) ran
the sender on elapsed time and supplied a clock to the receiver.
[STREAM-011](../stream-011/README.md) measured the receiver separately.
Here each endpoint times its own decisions. The driver gives the
endpoints no timeout, retry, finish or process-loss command.

In the earlier autonomous ports the ACK acceptance timestamp came from
the start of validation. The sender could still be authenticating a frame
or checking its digest when a deadline arrived. Both implementations
now check the current grant and attempt deadline before and after that
work. They keep the sender position and receive sequence unchanged if
either bound is reached. The [Go tests](sender_test.go) and
[Python tests](test_python_sender.py) exercise the boundary using
controlled clocks. Earlier records cannot tell us whether any past
acceptance crossed a deadline.

The [plan](plan.md) was fixed at
`6cecee5a2e7e719326f9b09f52de4289ccafd3d8`.
The [runner](run12.py) used
`2fe212d9c5f10cd3474f97af142d14d08193715f`.
See [build details](build.json). The observer supplied labels, test
metadata and grants for two paths with twelve C relay instances. In
each trial the supervisor stopped its own relay 7 child while the
child held one authenticated frame. After a successful alternate final
ACK submission, the observer confirmed receiver exit with input still
open before sending the ACK along the return path.

## Observations

Times are integer microseconds. Wait is the sender's interval from the
first attempt at the interrupted batch to sending it again. Recovery
ends at the sender's acceptance after validation. The receiver interval
runs separately from primary final ACK submission to the alternate
final ACK decision. There is no primary final ACK in the prefix cases.
Each trial links to the full record and the packet capture.

| Sender | Trial | Wait | Recovery | Receiver interval | Frames | Capture |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Python | [prefix7](evidence/python-prefix7.json) | 1,010,118 | 1,015,756 | — | 319 | [PCAP](evidence/python-prefix7.pcap) |
| Python | [final](evidence/python-final.json) | 5,000,980 | 5,005,314 | 4,998,301 | 276 | [PCAP](evidence/python-final.pcap) |
| Python | [delayed](evidence/python-delayed.json) | 5,010,119 | 6,216,875 | 6,206,803 | 276 | [PCAP](evidence/python-delayed.pcap) |
| Go | [prefix7](evidence/go-prefix7.json) | 1,000,430 | 1,007,345 | — | 318 | [PCAP](evidence/go-prefix7.pcap) |
| Go | [final](evidence/go-final.json) | 5,002,080 | 5,025,753 | 5,003,330 | 277 | [PCAP](evidence/go-final.pcap) |
| Go | [delayed](evidence/go-delayed.json) | 5,000,450 | 6,233,448 | 6,210,601 | 277 | [PCAP](evidence/go-delayed.pcap) |

The two prefix retries compared 8,960 stored bytes each. The four final
retries compared one byte each. The observer held the delayed alternate
DATA **after the last captured hop** and before handing it to the
receiver. The observed receiver intervals exceeded the old six-second
cutoff in both delayed trials. At sender acceptance the renewed alternate
grant had 468,216 µs remaining for Python and 457,897 µs for Go.
All 30 accepted ACKs met the applicable deadlines. All reopened files
matched their original bytes.

The [offline checker](audit12.py) reconciles 1,743 directed edge frames
and 2,097,116 Ethernet bytes with both endpoint timelines. A frame
represents one edge crossing on a simulated link. The PCAP cannot
establish a process exit, the internal feedback path, actual storage or
the truth of observer clocks. Those are local program observations.
A single operator ran the endpoints on one machine using pipes. No
live policy source, independent device, actual Ethernet link, IXO3
opening or IP underlay participated in this experiment.

## Reproduce

For the unscored developer exercise start with [the input guide](replay.md).
The [exporter](portable.py) checks all recordings before creating
[the index](evidence/inputs.json). The public kit contains the six
captures and anonymous clock rows without decision fields. Neither
raw trial JSON nor reference programs belong in that exercise.

From the repository root use Python 3.13 with
[the pinned dependencies](../../bcp/requirements.lock) and Go 1.26.
The following commands require no live peer or network.

```sh
python3 -I -B experiments/stream-012/run12.py --test-go
python3 -B -m unittest discover -s experiments/stream-012 -v
python3 -I -B experiments/stream-012/audit12.py experiments/stream-012/evidence go delayed
python3 -I -B experiments/stream-012/summary.py
```

For a new local series, also provide a C99 compiler and OpenSSL 3
development files as for the [original ports](../interop-008/ports/README.md).
Use a new private directory on a POSIX host. The runner verifies every
case before continuing. Preserve any stopped record and partial capture.
Labels, binary hashes, packet bytes and timings can vary.

```sh
python3 -I -B experiments/stream-012/run12.py "$(mktemp -d)/series"
```
