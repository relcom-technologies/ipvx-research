# STREAM-021 · Each node authorizes its own bulk worker

The two endpoints transferred one billion bytes in each direction
without a process that chooses routes or issues renewals for the lab.
The sender chose the primary and a disjoint alternate from the signed
advertisements. In the four interrupted large transfers, 375,441,920 to 422,627,840
bytes of each file belonged to groups that began on the alternate
after **every** primary permission had expired. The first retry took
place earlier, after a one-second wait for missing acknowledgements.

## What changed

[STREAM-020](../stream-020/README.md) already used separate bulk
workers. One controller held all the route state. In this experiment
each of 42 [participants](participant21.py) performed its own BCP
handshakes, signed or checked routes and maintained its own journal.
The [two endpoints](open21.py) opened both lanes and checked the IXO3
pair. Fourteen participants each launched one local worker, using the
same bulk protocol. The driver supplied a test topology, a common
start time, a direction and an object size. Only node 7 received the
fault condition. After setup the supervisor read the taps, waited for completion,
stopped the participants and verified the received file.

Starting with round 0 at 6.4 seconds, each endpoint advertised both
paths every 1.5 seconds. A relay could issue a [local
grant](refresh21.py) only with fresh signed announcements from both
directions of the same path in the same round. The two endpoints also
checked selection against the authorized path. A grant lasted at most
4.5 seconds from scheduled round start. Originating DATA waited for
round 3, giving the source time to hash the object. No central service,
account login, blockchain transaction or vote was required during
transfer. The synthetic state and the lab identities were preloaded.

In each fault, the process at node 7 stopped its held bulk child and
recorded the SIGKILL result. That node's BCP process stayed up to
record incoming announcements but stopped extending them. A complete
wave then used seven primary hops instead of fourteen. No node issued
a primary grant for a round starting after the stop. This exercise
covers the failure of the forwarding worker. It keeps both the host
and the BCP process alive. Replacing a failed BCP participant during
active transfer is a further test.

## Measured trials

Source 1 is Go and source 2 is Python. The middle number is the object
length in bytes. Transfer time in µs runs from the first group start
through acceptance of the final reply. Retry time in µs includes the
timeout and all 32 replacement acknowledgements from the affected
group's original start. Rounds count completed refresh cycles including
the final observation period. BCP counts control frames. The grants column counts
local issue events on primary and alternate respectively. Late groups
are whole attempts that began after the last primary deadline. Late
bytes count their application ranges, including any final partial group.
The short transfers ended before that deadline. Each table link opens an XZ
archive with the original 60 files.

| Trial | Transfer µs | Rounds | BCP | Grants | Retry µs | Late groups | Late bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [1-706561-control](evidence/1-706561-control.tar.xz) | 21,629 | 5 | 460 | 35 / 35 | — | 0 | 0 |
| [2-706561-control](evidence/2-706561-control.tar.xz) | 19,143 | 5 | 460 | 35 / 35 | — | 0 | 0 |
| [1-706561-prefix7](evidence/1-706561-prefix7.tar.xz) | 1,027,553 | 5 | 453 | 29 / 35 | 1,013,986 | 0 | 0 |
| [2-706561-prefix7](evidence/2-706561-prefix7.tar.xz) | 1,028,008 | 5 | 453 | 29 / 35 | 1,014,898 | 0 | 0 |
| [1-706561-ackgroup](evidence/1-706561-ackgroup.tar.xz) | 1,028,765 | 5 | 453 | 29 / 35 | 1,013,409 | 0 | 0 |
| [2-706561-ackgroup](evidence/2-706561-ackgroup.tar.xz) | 1,028,201 | 5 | 453 | 29 / 35 | 1,016,716 | 0 | 0 |
| [1-1000000000-control](evidence/1-1000000000-control.tar.xz) | 27,121,859 | 23 | 964 | 179 / 179 | — | 0 | 0 |
| [2-1000000000-control](evidence/2-1000000000-control.tar.xz) | 25,279,464 | 21 | 908 | 163 / 163 | — | 0 | 0 |
| [1-1000000000-prefix7](evidence/1-1000000000-prefix7.tar.xz) | 27,990,355 | 23 | 887 | 93 / 179 | 1,017,692 | 1273 | 417,057,280 |
| [2-1000000000-prefix7](evidence/2-1000000000-prefix7.tar.xz) | 26,501,755 | 22 | 866 | 93 / 171 | 1,019,457 | 1153 | 377,735,680 |
| [1-1000000000-ackgroup](evidence/1-1000000000-ackgroup.tar.xz) | 30,186,895 | 25 | 936 | 101 / 195 | 1,015,133 | 1290 | 422,627,840 |
| [2-1000000000-ackgroup](evidence/2-1000000000-ackgroup.tar.xz) | 26,638,223 | 22 | 866 | 93 / 171 | 1,011,822 | 1146 | 375,441,920 |

## Reproduction and limits

The [procedure](plan.md) was recorded at
`9d90d5f4541804536c8f974680483655f2a6571e` before capture. The participant
code and Python replay were recorded at
`bb868c0ada77ffba111881a2bdc99d64a2f1df4d`. A [missing local image](attempts.md)
stopped the first command before container startup. After checking the
rebuilt image at `8420dead02f09107cbdb567f78228b5fba9d7fc4`, all twelve trials
ran on 2026-12-20 UTC in the declared order. The Linux arm64 Go 1.26.4
worker was the unchanged STREAM-020 binary with SHA-256
`67198b22924616ca36745707069bc9225d3f48f88e20bbfcb644dd00147b21b1`.

The [offline procedure](replay.md) verifies the [recorded
results](evidence/observed.json). The additional Go control reader and
[archived-record checks](test_record21.py) were added during analysis.
The two project readers checked 504 signed participant logs,
8,159 BCP frames and 2,176 local grants. In each trial all
28 bulk sockets reported a 4,194,304-byte receive buffer. Link and
socket loss counters and loopback deltas were zero. Losses occurred
at the designated worker after the kernel delivered the records.
The Python reader checked all 31,815 short IXB2 arrivals and 2,415
selected large arrivals. Full files were checked during the experiment.
The recordings contain 53,760 unique payload bytes per large trial.

This evidence covers one kernel, one clock origin, a fixed export
policy, public reproducible keys and one administrator. Signing the
reports binds the recorded events to the fixtures. It cannot prove
who ran the experiment or when a particular pipe write took effect.
The grant schedule and signed nonce binding are experimental choices.
There is no claim of independent implementations, an operational
registry, congestion control or [IPvX 1.0 acceptance](../../docs/ipvx-roadmap.md#acceptance-exercise).
