# INTEROP-008 · Autonomous retry after relay exit

On 2026-12-19 the sender moved to the alternate path in all four
transfers without a timeout instruction. Each transfer delivered the
40,961-byte file, accepted five ACKs and matched the original file
after reopening. Both directions recovered from an interrupted DATA
frame and from a missing final ACK. The receiver compared 8,960 retained
bytes in the DATA cases and one byte in the ACK cases.

## What started the retry

The [Go](peer.go) and [Python](peer.py) senders used their own monotonic
clocks. Both used the same frame and ACK checks as before. After
configuration and a single start command, the [observer](clock_trial.py)
could deliver only a returned ACK or a grant extension to the sender.
The observer supplied neither the time nor the location of the failure
to the sender. It sent every frame through the virtual Ethernet pairs
in turn. Only the [relay supervisor](outage_relay.py) selected the
frame on which to stop its child.

The sender waited for its original ACK deadline. During both long
waits the observer extended the alternate grant once, from 4,000,000
to 6,700,000 µs after start. The primary grant expired. Renewal did
not reset the sender deadline. Neither shorter wait required renewal.

| Sender | Lost record | First send to retry (µs) | Past first deadline (µs) | Stop observed to retry observed (µs) | Start to done observed (µs) |
| --- | --- | ---: | ---: | ---: | ---: |
| Python | DATA | 1,003,795 | 3,795 | 1,001,403 | 1,026,000 |
| Python | Final ACK | 5,004,023 | 4,023 | 5,002,875 | 5,020,107 |
| Go | DATA | 1,004,192 | 4,192 | 1,001,750 | 1,025,007 |
| Go | Final ACK | 5,013,631 | 13,631 | 5,011,961 | 5,029,160 |

The first two intervals use sender events sampled before encoding a
batch. The last two use observer events. The observer saw the first
alternate Ethernet frame 1,002,015, 5,003,326, 1,003,001 and 5,012,440 µs
after confirming the stop, in table order. Completion here is receipt of
the sender's done message. Process exits and file checks followed.
The largest observed difference between the two readings for
one event was 1,520 µs. It includes the difference between clock origins,
encoding, scheduling and pipe delivery. Each row represents one attempt.
These samples do not establish a performance distribution.

## What was checked

The [reports](clock/results.json), [labels](clock/attempts.jsonl)
and [Linux counters](clock/links.json) cover 1,190 frames and 1,446,662
bytes on transmit and the same on receive, including the last frame
into node 7 in each case. The [offline replay](clock.md) checks each
edge and the ordering of packet and process observations. Separate
[tests](test_clock_sender.py) use idle and incomplete input, a second
timeout, late primary ACKs, expired grants and forbidden commands.

The [plan](clock-plan.md) was fixed at
`d6c992060461bc70cee04bb26c9347d408661818`. All four cases passed
on the first run at `127b5f7e8476796bb097c5ad49029d759ea4796a` using
the [same container recipes](linux.md). The supervised series took
17,531,105 µs, including setup and removal of the virtual pairs.

| Linux arm64 artifact | SHA-256 |
| --- | --- |
| Compiler image | `4460e49205f6e9d145228bf7dfbc68f19e4a3a8d676ae9e5d696171da3c306e5` |
| Runtime image | `838ba1f55aa6c6fab4648d4c186482a205671a58d0fc159f9a853244df5062d4` |
| Go peer | `221dc9caca5953fd2189f0ad31f8124c0e34cc76cc4eaee20f5f157a022beca5` |
| C library | `de3e88b68fe016b6a92a9d65979490323dbfc31418ce49a571d1414d3e7e9784` |

For offline verification use the BCP Python environment from the
repository root. The full unit suite also needs a Go and C toolchain.

```sh
p=experiments/interop-008/ports
python3 -I -B "$p/check_clock.py" "$p/clock"
python3 -B -m unittest discover -s "$p" -v
```

For a new optional Linux run, follow [image and binary preparation](linux.md)
through the build step in a fresh directory, then run only the clock mode.

```sh
bash "$p/capture-linux.sh" "$runtime" "$d/run" clock
python3 -I -S -B "$p/unpack_linux.py" "$d/run/transfer.tar" "$d/verified"
python3 -I -B "$p/check_clock.py" "$d/verified"
```

One team still operated the container. The receiver and relays relied
on observer time. The observer provisioned paths, file metadata and
test grants. The sender detects missing ACKs and cannot determine the
cause from silence. Process termination and file persistence depend on
observer reports. Large transfers with this failure, discovery of paths
and operation across independent networks remain open.
