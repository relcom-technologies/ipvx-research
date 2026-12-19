# STREAM-015 · Who can renew the alternate path?

In six local trials the primary path failed after the receiver had
saved the file. The sender needed a final digest acknowledgement.
In both transfer directions a complete renewal let the sender repeat
only the last 2,560 bytes. Losing either the request or the answer
stopped the sender at the original deadline. Four local extensions
could coexist with a sender that had no permission to retry.

[Plan](plan.md) and [experimental profile](profile.md) at
`89b688561cd6c27ef1222213d0bc76780b18c372`.
[Runner](run15.py), [participants](node15.py), [renewal logic](renewal.py)
and both file workers at `f1e9f173f765b75ebfb3186a4d4c6c5b72030b13`.
The first timed series on 2026-12-19 completed in the planned order.
The [tool fingerprints](build.json), [captures and logs](evidence/)
and [derived observations](observed.json) are retained here.

## What happened

Each row starts with a new opening. Sender 2 uses Python and receiver
1 uses Go. They exchange roles in the last three trials. The observer
records 320 setup frames per row on a 42-node model. It disconnects
all links touching the 20 nodes of site C at the first submission of
the final ACK. The receiver has already saved all 43,520 bytes.
Both files were reopened and compared in each trial.

| Sender | Renewal | ROUTE submissions | Grants | Repeated bytes | ACKs accepted | Sender outcome | Receiver closed at µs |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| Python | complete | 14 | 8 | 2,560 | 5 | confirmed | 5,033,534 |
| Python | request lost | 4 | 0 | 0 | 4 | expired | 4,001,055 |
| Python | answer lost | 11 | 4 | 0 | 4 | expired | 6,701,072 |
| Go | complete | 14 | 8 | 2,560 | 5 | confirmed | 5,029,080 |
| Go | request lost | 4 | 0 | 0 | 4 | expired | 4,005,073 |
| Go | answer lost | 11 | 4 | 0 | 4 | expired | 6,705,085 |

Times use each worker's elapsed clock. Each sender requested renewal
at about 2.5 seconds. The observer measured 19,201 µs for Python's
complete round and 40,755 µs for Go's. The senders retried at 5,005,028
and 5,000,893 µs after submitting their final batches. These two
observations cannot establish a performance difference. In the loss
cases the sender expired between 4,000,243 and 4,001,075 µs after start.
The original authorization expired at exactly 4,000,000 µs.

## How to read the evidence

1. The setup reuses [STREAM-014](../stream-014/README.md) through
   the two verified IXO3 receipts. Its control ledger ends there.
   Eight processes each replay only adjacent history and recover
   the original neighbour session deadlines. Each of the six interior
   participants owns a C forwarding instance. The two endpoint
   participants can extend their respective file workers through
   inherited pipe descriptors.
2. The opt-in `renew-send` worker asks once while the final ACK is
   outstanding. The observer forwards the request and captures ROUTE
   submissions in `renew.pcap`. Each signed export depends on local
   checks of the opening, neighbours, time, direction and policy.
   The receiver extends first, then the relays on the return trip,
   then the sender. The observer neither schedules nor issues renewal.
3. `outbound` loses the fourth request transmission before ingress.
   `inbound` loses the fourth return transmission. Only the receiver
   and its three closest relays obtain extensions in that case.
   Across all six captures 58 submissions include four deliberately
   dropped ones. The [ROUTE checker](audit_waves.py) verifies the four
   drops against copies of the intended receivers' state.
4. The [delivery checker](audit_delivery.py) replays 1,638 complete
   bulk crossings carrying 2,090,172 Ethernet bytes. It separately
   verifies all six missing primary ACKs from the logs. The
   [combined checker](verify15.py) derives the keys and path from
   each opening and checks freshness across trials. File comparisons
   occurred at runtime. Offline replay can check the authenticated
   payloads and endpoint records, but cannot reopen a deleted worker
   directory.

Before running the series, local tests exposed a missing outbound
receipt check and a one-microsecond difference in the reconstruction
of handshake send times. [Regression tests](test_restore.py) cover
these cases and changed outgoing signatures. A synthetic setup hop
takes one microsecond. The send precedes the recorded ingress.

## Reproduce

Use Python 3.13 with the [BCP dependencies](../../bcp/requirements.lock)
from this directory. The offline checks do not start timed workers.

```sh
set -eu
work=$(mktemp -d)
python3 -I -B verify15.py "$PWD/evidence" > "$work/observed.json"
cmp observed.json "$work/observed.json"
python3 -B -m unittest discover -s . -v
```

For a fresh local experiment, also install Go, a C compiler and
OpenSSL development files. Use the same temporary directory and
new paths. A 20-second watchdog applies to each case. The first
unexpected result stops the series and preserves available records.
Session material and elapsed times vary between runs.

```sh
work=$(cd "$work" && pwd -P)
python3 -I -B build15.py "$work/tools"
python3 -I -B run15.py "$work/tools/peer" "$work/tools/relay.so" "$work/trials"
python3 -I -B verify15.py "$work/trials"
```

## Remaining limits

One operator supplies the synthetic registry, opening, provisioning,
common start signal and local pipe forwarding. The processes share
a host, a clock source and public test identities. The parent still
has access to the file pipes. No hostile supervisor or independent
administration was tested. The profile covers one extension with a
fixed path and checkpoint. A partial return cannot revoke already
issued local grants. A registry change during the round, asynchronous
startup, independent implementations, real interfaces, external
operators and NET-001-L still need separate evidence. No protocol
or release decision follows from this series.
