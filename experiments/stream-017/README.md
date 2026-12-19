# STREAM-017 · Can a route renewal make an old permission last longer?

**Four extensions reached the local age limit. A fifth signed exchange
could not move it.** With the same registry header, the sender accepted
a receipt one microsecond before expiry and rejected it at expiry.
In both cases the file had already arrived. The earlier success also
shows that an unseen withdrawal can still leave time for a retry.

The [plan](plan.md) and [profile](profile.md) were fixed at
`1e2fc759a73e37e4da765e3cfd6a9ddbb4f7dfd3`. The [runner](run17.py),
[fixture](registry17.py), worker modes and tests were committed at
`7a292b1e1bf24e5b67659a9e0d558f6eacd0a242` before the first series on
2026-12-19. It completed in the declared order. See the [tool
fingerprints](build.json), [captures and ledgers](evidence/) and
[observations](observed.json).

## What happened

Each row ran twice, with Python and then Go sending. Twelve C relays
served two paths in a 42-identity fixture. A complete copy of the
43,520-byte file was checked on disk in **all 16** trials. Loss of
the primary digest ACK preceded the loss of the 20-node site.
The last two blocks total 2,560 bytes. A repeated block compares
against the existing file. It does not append another copy.

The simulated transfer clock starts after 2,040,320 µs of setup.
T is 8,959,680 µs on this clock. Only the last row has an expiry
later than T. Each count below is per direction.

| Case | Final decision | IXB2 crossings | Bytes compared again | Sender confirmed | Receiver finished normally |
| --- | --- | ---: | ---: | --- | --- |
| before | ACK processed at T−1 µs | 287 | 2,560 | yes | yes |
| data | Hold second DATA at fourth relay until T | 277 | 1,280 | no | no |
| after | Same hold until T+1 µs | 277 | 1,280 | no | no |
| receive | Process queued second DATA at T | 280 | 1,280 | no | no |
| ack | Hold ACK at fourth relay until T | 284 | 2,560 | no | yes |
| accept | Process queued ACK at T | 287 | 2,560 | no | yes |
| over | Offer expiry one microsecond too late | 266 | 0 | no | no |
| younger | Process ACK at T with one second left | 287 | 2,560 | yes | yes |

At 3.5 simulated seconds we issued a signed withdrawal in all 14
older-header trials and delivered it to nobody. In the two `before`
runs the senders still accepted confirmation 5,459,679 µs after
issuance. This interval follows directly from the chosen schedule.
It measures neither registry delivery nor worst-case exposure.
The two `younger` controls used a header one second younger and no
withdrawal. Both accepted at T. In `accept` both refused even though
the ACK reached the endpoint queue earlier.

## What enforces the limit

The [reader clock](../bcp02-net-001-l/freshness.py) retains its largest
observed UTC offset across successive uses in one local clock domain.
The older of the packet and latest headers determines the first stale
whole second. Round down at the fixed worker origin and retain the
existing 190-second ceiling. A repeated read or opening cannot restore
elapsed time on an unchanged header. The [clock tests](test_fence.py)
include subsecond corrections, cumulative drift, a new view with the
old packet header, a new opening and loss of time trust.

In each trial the controller completed five signed ROUTE exchanges.
The alternate expiry advanced to 5.5, 7, 8.5 seconds and then the
header limit. Each round required both permissions and the original
sessions. The fifth exchange yielded no extension. In both `over`
runs the controller deliberately offered an excessive expiry.
Both endpoints and all six relays refused it, 16 refusals in total.
All six relay holds in the other rows ended with a discarded output.

The opt-in [Go](../interop-008/ports/peer.go) and [Python](../interop-008/ports/peer.py)
file ports and [C relay](../interop-007/relay.h) enforce their local
provisioned limit. [NET-001-L](../bcp02-net-001-l/README.md) applies the
same clock rule across reads and snapshots. Its mandatory read failures
still stop use immediately. The transfer experiment supplies an
authenticated synthetic view in memory. It does not drive the live
reader or simulate its probe schedule.

## Reproduce the checks

Use Python 3.13 and the [BCP dependencies](../../bcp/requirements.lock)
from this directory. The [verifier](verify17.py) reconstructs 6,240
BCP frames, 80 refreshes, [4,490 IXB2 crossings](check_bulk17.py)
(5,730,980 Ethernet bytes) and [934 command and response pairs](check_workers17.py).
It authenticates the separate dropped ACKs and signed fixture updates.
The [negative tests](test_replay17.py) change deadlines, substitute a
different signed view, mix openings, damage captures and suppress
refusals. They work on private copies.

```sh
set -eu
work=$(mktemp -d)
python3 -I -B verify17.py "$PWD/evidence" > "$work/observed.json"
cmp observed.json "$work/observed.json"
python3 -B -m unittest discover -s . -v
```

A fresh private series also needs Go, a C compiler and OpenSSL
development files. Use new directories. The openings, keys and
captured bytes change on each run.

```sh
python3 -I -B build17.py "$work/tools"
python3 -I -B run17.py "$work/tools/peer" "$work/tools/relay.so" "$work/new"
python3 -I -B verify17.py "$work/new" > "$work/repeated.json"
cmp observed.json "$work/repeated.json"
```

## Limits and next step

One host, one controller, public test keys and synthetic clocks.
Files were reopened during the run. The ledger records the result
and the replay reconstructs the bytes, but it cannot attest that a
temporary file existed or prove the authenticity of the lab operator.
There is no physical link, independent operator, real-time scheduling
guarantee, release decision or live transaction here.

Next, give separate participants their own time origins, verified
reads and queues. Check earlier local invalidation after a clock
correction or mandatory read failure while another participant still
has time left. Sending a common absolute monotonic deadline between
machines would be incorrect.
