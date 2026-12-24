# STREAM-020 · A group of 32 batches over Ethernet

Both endpoints delivered a billion bytes in each of three conditions.
The first used only the primary path. In the second the relay forwarded
seven chunks of the affected group and withheld the rest. In the third
it forwarded the entire group and withheld all 32 replies as they arrived.
In both cases the sender repeated 327,680 bytes on the alternate path.
The receiver compared 8,960 or 327,680 bytes with the existing file
and appended only new data. All four interrupted large transfers
completed their repeated group within 1.028 seconds of the first attempt,
including the one-second timeout.

## How to read the result

The [earlier model](../stream-019/README.md) used synthetic time. Here
14 bulk processes exchanged frames over unaddressed Linux Ethernet
pairs using real clocks and two already opened routes. No artificial
delay or rate limit was applied to the links. A fixed burst schedule
at the sender controlled submission. These results cannot establish
the earlier model's 25 ms condition or predict a remote site's speed.

A single driver handled the 42 BCP identities, the IXO3 pair and the
renewals. Each path had six separate transit processes. Relay 7 on the
primary was the only worker given the failure condition. The driver
confirmed its termination before the sender timed out in all eight
interrupted trials. Neither endpoint received instructions to switch.
The sender chose the existing alternate once when the entire group
had no replies. There was no route discovery or registry update during
that switch. Both controls at each size stayed on the primary.

The [archived timestamps](test_record20.py) distinguish the start of
the relay's hold from its termination. In the four partial deliveries
the relay began withholding DATA 49 to 222 µs before the recipient
read the seventh chunk. In the four reply losses the relay began
withholding ACKs 6,770 to 7,603 µs before the recipient read the last
chunk of the group. In each case that read preceded confirmation of
process death. On retry the recipient reported the corresponding file
extent. All observations used one local clock. The relative timing may
change on another system.

## Measurements

The first number is the sender, 1 for Go or 2 for Python. The next is
the object length in bytes. Times are integer microseconds. Transfer
runs from first group start to acceptance of the file's final reply.
Retry, first ACK and last ACK are measured from the **original start**
of the interrupted group. The last two columns count retained IXB2
ingress records and BCP frames. Each link crossing counts separately.
Each name links to the compressed records.

| Trial | Transfer | Retry | First ACK on retry | Last ACK on retry | Ingress samples | BCP frames |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [1-706561-control](evidence/1-706561-control.tar.xz) | 19,847 | — | — | — | 4,361 | 348 |
| [2-706561-control](evidence/2-706561-control.tar.xz) | 21,032 | — | — | — | 4,361 | 348 |
| [1-706561-prefix7](evidence/1-706561-prefix7.tar.xz) | 1,027,183 | 1,004,648 | 1,012,472 | 1,014,551 | 5,157 | 348 |
| [2-706561-prefix7](evidence/2-706561-prefix7.tar.xz) | 1,022,629 | 1,000,501 | 1,008,720 | 1,011,205 | 5,406 | 348 |
| [1-706561-ackgroup](evidence/1-706561-ackgroup.tar.xz) | 1,033,202 | 1,000,845 | 1,015,561 | 1,019,927 | 6,281 | 348 |
| [2-706561-ackgroup](evidence/2-706561-ackgroup.tar.xz) | 1,022,869 | 1,002,716 | 1,010,821 | 1,011,748 | 6,249 | 348 |
| [1-1000000000-control](evidence/1-1000000000-control.tar.xz) | 27,567,342 | — | — | — | 336 | 852 |
| [2-1000000000-control](evidence/2-1000000000-control.tar.xz) | 25,609,408 | — | — | — | 336 | 796 |
| [1-1000000000-prefix7](evidence/1-1000000000-prefix7.tar.xz) | 28,532,386 | 1,010,300 | 1,020,018 | 1,027,395 | 412 | 712 |
| [2-1000000000-prefix7](evidence/2-1000000000-prefix7.tar.xz) | 25,928,810 | 1,003,977 | 1,012,146 | 1,012,802 | 421 | 698 |
| [1-1000000000-ackgroup](evidence/1-1000000000-ackgroup.tar.xz) | 28,504,368 | 1,002,490 | 1,010,670 | 1,014,712 | 456 | 712 |
| [2-1000000000-ackgroup](evidence/2-1000000000-ackgroup.tar.xz) | 26,037,294 | 1,003,374 | 1,011,366 | 1,012,125 | 454 | 698 |

All 36,951,558 bulk crossings and 47,142,881,254 bulk Ethernet bytes
matched the [precomputed totals](plan.md). The 6,556 control frames
are separate. Interface counters included both protocols. Each bulk
socket reported a 4,194,304-byte receive buffer. All socket and link
drop counters and loopback deltas were zero. Loss was imposed in the
relay after the kernel delivered the records.

The [offline replay](replay.md) checks all 31,815 short crossings,
including complete short files, and 2,415 selected large crossings.
For each large trial those samples cover 53,760 unique payload bytes.
The whole file's SHA-256 was checked by the sender, recipient and driver
during the trial, with the final digest carried by the last ACK. The
large files existed only on the temporary filesystem at the receiver.
The [full results](evidence/observed.json) include archive hashes,
grant counts, supervisor intervals, child CPU time and the largest
reported child RSS. CPU time sums across processes. RSS is not the
aggregate working set of the lab.

## Provenance and limits

On 2026-12-19 the [plan](plan.md) was recorded at
`686f451d6c120a3dbfa71df989aa6f4e1a3f2894` and the workers, supervisor
and replay at `d54b3098e210e6a7ff29f991ee8b3fc7605a298e`. All 12 trials passed
on the first attempt in the declared order, each in a fresh container.
The Linux arm64 image was
`sha256:c6d9a2983822852aeb8a89ee1afc73c3b65f9462969c6f9124327ebb6b2894e6`
with Python 3.12.16 and cryptography 50.0.2. The Go 1.26.4 worker
SHA-256 was `67198b22924616ca36745707069bc9225d3f48f88e20bbfcb644dd00147b21b1`.
Before measurement, three existing Go unit tests lacked their external
fixture files in the test container. The Linux suite passed when the
published inputs from STREAM-003, STREAM-004 and STREAM-005 were included.

One operator controlled both implementations, all sessions and the
synthetic registry. Reviewers can replay the captures without a Relcom
account. This gives no evidence of an external implementation, live
finality, congestion control, partial ACK recovery or delivery across
operators. Further work must combine autonomous route refresh and bulk
delivery, test rights changes during a group and establish independent
site operation under the [release criteria](../../docs/ipvx-roadmap.md#acceptance-exercise).
