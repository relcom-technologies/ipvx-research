# STREAM-014 · File delivery after a simulated site loss

Four transfers finished byte for byte after the primary path lost its
entire transit site. Both ends used their own elapsed clocks. The
sender switched after a missing acknowledgement, with no switch
command. In two cases the original grant expired before the retry.
Those cases required a fresh authorization on the surviving path.

One operator ran all cases on one computer with a synthetic registry
view, pipes and in-memory links. No outside network participated.
The [plan](plan.md) was fixed at `b111091953387c963272de1042aa3205e5f3633d`.
The [runner](run14.py) and [offline verifier](verify14.py) were fixed
at `6c1adfd40fcce15316b6d7ca879b50629bdb5c8a`. The first recorded series
completed in the planned order without a repeat. See [build metadata](build.json)
and the [machine-readable results](observed.json). Subsequent regression
tests found that the shared verifier passed an unnecessary keyword to
the older STREAM-010 test hook. Restoring its original call signature
left the STREAM-014 branch and recorded results unchanged.

## From route selection to file delivery

1. [The controller](sites.py) used 42 simulated actors, 52 neighbour
   sessions and 12 candidate routes. It checked the source's choice
   against each modified policy and authenticated both IXO3 receipts.
   The receiver learned the file length, digest and path material. Only
   the sending process got a copy of the input file.
2. Node 2 ran Python and node 1 ran Go. Each run used new control
   sessions and content keys. The first and last 43,520 bytes of
   [the public vectors](../stream-013/cases.json) supplied [node 1](evidence/input-1)
   and [node 2](evidence/input-2) respectively. These are byte slices.
   Neither has to parse as a JSON document. The sender checked the
   complete input and rechecked each batch before release.
3. Site C contained nodes 3–22. Disabling every incident link removed
   the primary path and left six candidates through a common branch.
   Neither refreshing the primary nor opening a fresh disjoint pair
   was possible. The previously accepted alternate still worked.
4. In `prefix7`, the last chunk of the third batch never crossed the
   first link. The receiver compared the 8,960 bytes already present
   on disk, then appended the missing data. In `final`, the file
   had reached the receiver but its last ACK was lost. The receiver
   compared the two repeated chunks, totalling 2,560 bytes. No duplicate
   bytes were appended. The controller reopened both files after
   worker exit and compared their full contents.

## Measurements

All times are in microseconds. Wait and recovery start at the initial
submission of the interrupted batch. Wait ends at retransmission,
recovery at the sender's acceptance of the replacement ACK. Margin is
the time left on the active grant at the last accepted ACK. Refresh
covers the signed control exchange, excluding grant distribution to
the workers. A dash means no refresh was needed.

| Sender | Trial ledger | Wait | Recovery | Refresh | Margin | Control frames | Bulk frames |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | [prefix7](evidence/2-prefix7/trial.json) | 1,005,122 | 1,011,490 | — | 2,949,182 | [320](evidence/2-prefix7/control.pcap) | [322](evidence/2-prefix7/bulk.pcap) |
| Python | [final](evidence/2-final/trial.json) | 5,005,130 | 5,009,261 | 34,424 | 1,684,291 | [334](evidence/2-final/control.pcap) | [287](evidence/2-final/bulk.pcap) |
| Go | [prefix7](evidence/1-prefix7/trial.json) | 1,000,219 | 1,002,145 | — | 2,984,299 | [320](evidence/1-prefix7/control.pcap) | [322](evidence/1-prefix7/bulk.pcap) |
| Go | [final](evidence/1-final/trial.json) | 5,001,095 | 5,025,482 | 30,302 | 1,664,651 | [334](evidence/1-final/control.pcap) | [287](evidence/1-final/bulk.pcap) |

The two final cases needed fourteen signed advertisements each.
The controller rechecked the same route bindings in both directions
before extending the receiver, six C relay instances and the sender
from 4,000,000 to 6,700,000 microseconds. The [clock checker](audit_time.py)
reconciled all twenty accepted ACKs. The [bulk checker](audit_bulk.py)
verified 1,218 Ethernet crossings carrying 1,548,820 bytes including
headers. Control traffic contributed a further 1,308 crossings.
The dropped submissions are in the ledgers and excluded from ingress.

## Reproduce

From this directory use Python 3.13 with the [BCP dependencies](../../bcp/requirements.lock).
Only the optional build and fresh local run need Go, a C compiler and
OpenSSL development files. The verifier and comparison below replay the
recordings without workers, sockets or a wall-clock experiment.

```sh
set -eu
work=$(mktemp -d)
python3 -I -B verify14.py "$PWD/evidence" > "$work/observed.json"
cmp observed.json "$work/observed.json"
python3 -B -m unittest discover -s . -v
```

For a new local series use empty output paths under the same temporary
directory. Each case has a 20-second watchdog. A failure stops the
series and leaves the available evidence with a stopped ledger. Keep
that directory when investigating the cause. Paths, random session
material and elapsed observations are checked against the plan.
Random bytes and clock readings will differ on a new run.

```sh
python3 -I -B build14.py "$work/tools"
python3 -I -B run14.py "$work/tools/peer" "$work/tools/relay.so" "$work/series"
python3 -I -B verify14.py "$work/series"
```

## Interpretation

All fixture identities are public. These captures allow the reader
to recover the test keys. They cannot establish production secrecy.
The observer supplied the outage, signed refresh schedule and local
link observations. The captures alone cannot prove clock accuracy,
physical separation, disk durability or autonomous renewal by different
operators. No live registry, DNS lookup, physical link or competing IP
transfer was measured. NET-001-L and the IPvX 1.0 acceptance criteria
remain open.
