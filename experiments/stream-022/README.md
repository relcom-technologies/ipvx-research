# STREAM-022 · Losing an entire logical router

All twelve files arrived with matching digests. In eight trials a single
signal stopped both of node 7's processes. Its neighbours kept sending
signed announcements. The passive taps recorded **96 frames without a
corresponding receive event**. The four interrupted billion-byte transfers
each carried 390,187,520 to 421,644,800 bytes on the alternate in groups
that started after every primary permission expired.

## How the failure was observed

In [STREAM-021](../stream-021/README.md) the local routing process
remained up after its forwarding worker stopped. Here the [router](participant22.py)
saved its signed journal through the worker's hold. The barrier used a
local pipe to report readiness, then the process waited for a signal.
The [supervisor](run22.py) verified the two-member process
group and sent one SIGKILL. It waited for the BCP process and the
adopted forwarding worker separately. Both exit statuses were −9
before the one-second sender timeout in every fault. The supervisor
sent no switch instruction. There was no route withdrawal from node 7.

In the 48 full refresh rounds following those waits the two halves
of the primary exchanged seven frames per round. Each round ended
with one frame at the port facing node 4 and one at the port facing
node 13 on the lost participant. Signatures can be checked on those
bytes without asserting that node 7 received them. The 41 surviving
speakers produced no new primary permission from these rounds.
The alternate still carried fourteen refresh frames per round.

The sender retried the interrupted group on the already opened
disjoint path before the earliest last primary permission expired.
In the four large fault trials the first replacement reply was
accepted 0.992912 to 1.003032 seconds after the signal request.
That includes the remainder of the one-second timeout. The last
primary expiry is a later measurement boundary.

## Trial records

Sender 1 used Go and sender 2 used Python. The next number is file
size in bytes. In prefix7 the relay forwarded seven chunks of a group
and held the rest. In ackgroup it held all 32 replies. The transfer
interval runs from initial group start to final reply acceptance.
BCP counts observed control frames, gap counts transmissions without
logged reception, wait runs from the signal request through both
exit observations, and ACK runs from the second wait through first
replacement reply acceptance. Late bytes count whole group attempts
starting on the alternate after all primary permissions expired.

| Archive | Transfer µs | BCP | Gap | Wait µs | ACK µs | Late bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [1-706561-control](evidence/1-706561-control.tar.xz) | 26,634 | 460 | 0 | — | — | — |
| [2-706561-control](evidence/2-706561-control.tar.xz) | 19,127 | 460 | 0 | — | — | — |
| [1-706561-prefix7](evidence/1-706561-prefix7.tar.xz) | 1,031,438 | 453 | 2 | 36,480 | 959,811 | 0 |
| [2-706561-prefix7](evidence/2-706561-prefix7.tar.xz) | 1,024,865 | 453 | 2 | 16,854 | 982,903 | 0 |
| [1-706561-ackgroup](evidence/1-706561-ackgroup.tar.xz) | 1,026,506 | 453 | 2 | 38,475 | 955,733 | 0 |
| [2-706561-ackgroup](evidence/2-706561-ackgroup.tar.xz) | 1,033,918 | 453 | 2 | 34,635 | 968,488 | 0 |
| [1-1000000000-control](evidence/1-1000000000-control.tar.xz) | 27,863,628 | 964 | 0 | — | — | — |
| [2-1000000000-control](evidence/2-1000000000-control.tar.xz) | 25,910,911 | 936 | 0 | — | — | — |
| [1-1000000000-prefix7](evidence/1-1000000000-prefix7.tar.xz) | 28,060,728 | 887 | 22 | 34,816 | 968,216 | 419,023,360 |
| [2-1000000000-prefix7](evidence/2-1000000000-prefix7.tar.xz) | 27,441,017 | 887 | 22 | 35,800 | 957,112 | 393,792,000 |
| [1-1000000000-ackgroup](evidence/1-1000000000-ackgroup.tar.xz) | 28,024,501 | 887 | 22 | 17,148 | 984,410 | 421,644,800 |
| [2-1000000000-ackgroup](evidence/2-1000000000-ackgroup.tar.xz) | 27,028,812 | 887 | 22 | 36,386 | 959,782 | 390,187,520 |

## Reproduction and limits

The [plan](plan.md) was recorded at `7df9ce7a2da8672b40a869e0a260495c9a72d9e3`.
The capture code at `aefe78bf590f1ffa2d63dc880d275cf16c2b1441` was unchanged
throughout. An [offline path interruption](attempts.md) following the
eighth capture was recorded at `598326e584d2fbce1a9c7b0b4784f67ca2037c95`.
All twelve measurements took place on 2026-12-20 UTC.

[Offline replay](replay.md) in Python and Go agreed on 8,180 BCP
frames, 2,184 grants, 96 unmatched frames and the late byte counts.
The Python checks also cover bulk accounting for 36,951,558 crossings.
Link and socket loss counters and loopback deltas were zero. Full
files were verified on the live test filesystem. The archives retain
53,760 unique payload bytes per large trial. The [summary](evidence/observed.json)
and observed logs are local test evidence.

One administrator, a synthetic registry, public fixture keys and
one ARM64 Linux kernel served all 42 participants and 52 virtual
Ethernet pairs. The hold was deliberate and occurred at a known group.
The two processes died while the host and virtual interfaces stayed
up. A physical outage, a restart under changed permissions, independent
operators and [IPvX 1.0 acceptance](../../docs/ipvx-roadmap.md#acceptance-exercise)
remain open.
