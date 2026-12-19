# STREAM-019 · Waiting for replies in groups

How many bytes can the sender leave unconfirmed while still recovering
after a relay stops? This [experiment](plan.md) keeps the
[IXB2 format](../stream-002/wire.go), a maximum of eight DATA chunks per
batch and one authenticated acknowledgement per batch. Only the number
of batches sent before waiting changes. Width 32 permits 327,680 bytes
in flight instead of 10,240. This is a fixed group, with no sliding
window, negotiation, pacing or congestion control.

## What runs

One process creates two endpoints and two alternative relay roles.
It uses freshly generated contexts, link and endpoint keys and sequence
numbers starting at one on each path. The sender generates bytes using
[the existing source](../stream-002/file_source.go). The relay verifies
the incoming link and forwards the sealed contents. The recipient
writes the received chunks to a private file. To confirm completion,
it synchronizes, reopens and hashes the file, then sends the digest back
in the final acknowledgement. The sender compares it to its expected
digest. The temporary file is removed after each case.

Both paths start with permission. Local code checks each output using
[STREAM-018](../stream-018/gate18.go), separately for each direction
of a trial and each participant on each path. Renewal runs on a
synthetic clock every three seconds, within the original 190-second
ceiling. A relay loss permits retry on the existing alternate from
the first unconfirmed offset. A local refusal between holding and
releasing a frame ends the trial with no fallback.

The clock charges one wait per group plus the rounded cost of the
DATA and ACK frames on one modelled 250 Mbit/s link. An interrupted
group still costs its full reservation. A missing reply adds one second.
A new group or timeout must finish strictly before 178 s. The guard stops
the trial before starting a step that cannot fit. No process sleeps for
these intervals. These times describe the model and cannot predict
throughput on a particular network.

## Short series

The [60 public records](short.jsonl) cover both sources, widths 1, 16
and 32 and two modelled waits of 1 and 25 ms. Each object contains 69
full batches and a single final byte. The macOS arm64 and Debian 13
x86-64 runs produced byte-identical summaries on 2026-12-19 UTC.
The Linux service ran as a temporary unprivileged user with only
loopback available, at most 0.5 CPU and 512 MiB, for up to 180 seconds.
Its private working directory was removed. SHA-256 of each summary
was `480c9f75b15855c0e942be525bff2a6005583e4644f7a6867b84c20f084381ef`.

| Event | Trials | Observed outcome |
| --- | ---: | --- |
| No loss | 12 | All 706,561 bytes confirmed on the primary |
| Primary lost partway through a group | 12 | The alternate completed after comparing 8,960 repeated bytes |
| Lost final acknowledgement | 12 | Only the last byte repeated on the alternate |
| Permission revoked at relay release | 12 | Code 5, no further output and no switch |
| State unavailable at relay release | 12 | Code 4, no further output and no switch |

At width 32 the sender had already emitted 256 DATA frames in the
affected group. Seven had reached the file. The recipient kept
336,640 bytes, the sender had confirmation for 327,680 and the
relay abandoned 249 frames including the held one. Stopping cannot
recall bytes already delivered. A larger group exposes a larger
unconfirmed tail to interruption.

## Billion-byte series

The [24 records](large.jsonl) cover the two complete directions.
Each table row applies to **each** source. The durations below are
charged by the [schedule](plan.md). Actual network transfer times
were not measured. A successful transfer
confirmed 97,657 batches and the expected SHA-256
`1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f`.

| Wait | Width | Bytes outstanding at most | Control, charged seconds | Loss case, charged seconds | Confirmed bytes, control / loss |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 ms | 1 | 10,240 | 134.082786 | 135.084159 | 1,000,000,000 / 1,000,000,000 |
| 1 ms | 16 | 163,840 | 42.529786 | 43.536754 | 1,000,000,000 / 1,000,000,000 |
| 1 ms | 32 | 327,680 | 39.477786 | 40.490722 | 1,000,000,000 / 1,000,000,000 |
| 25 ms | 1 | 10,240 | 177.991595 (stop) | 177.991595 (stop) | 71,833,600 / 71,833,600 |
| 25 ms | 16 | 163,840 | 177.973096 (stop) | 177.982120 (stop) | 941,588,480 / 936,181,760 |
| 25 ms | 32 | 327,680 | 112.725786 | 113.762722 | 1,000,000,000 / 1,000,000,000 |

Of 24 planned trials, 16 completed and eight stopped at the guard.
Width 1 at 25 ms stopped **before the scheduled loss**. Width 16 at
25 ms switched in the loss case, then ran out of budget. Switching
alone therefore does not imply completion. At width 32 the sender
used 3,052 groups without loss or 3,053 with loss. The loss case
continued from byte 499,712,000 and verified 8,960 repeated bytes.

### Execution record

On 2026-12-19 UTC the [first attempt](first-run.jsonl) used the first
build on Linux guest A. It ran the combined series and stopped at the
wrapper timeout after 18 complete records. This is a failed full run.
We retained its twelve source 1 records and all six source 2 records.
A separate invocation of the later build on Linux guest B ran the entire
source 2 series in parallel and exited successfully. The six overlapping
records matched byte for byte. The combined evidence uses guest A for
source 1 and guest B for source 2. There were 24 distinct cases. There
was no single successful execution of the whole matrix on a guest.
Both test processes were gone after the runs and available disk space
returned to the earlier values.

One service per Ubuntu x86-64 VM ran under a temporary unprivileged user
with zero effective capabilities and only loopback available. The limit
was one CPU, 512 MiB and 1,200 seconds per service. The wrapper checked
the binary digest and allowed 1,150 seconds for the whole child process.
This separate **wall-clock** limit covered generation, record processing,
storage and readback across trials. It has no connection to the per-trial
178-second guard, which is evaluated only against modelled time.
No file contents were transferred between VMs.

## Revisions and limits

The [plan](plan.md) was committed at
`fb53ec77f5bd641a03da0a553ac5e84c106881d0`.
The [first build](build.json) at
`0b3fc157870ac7912c2f71d2460d7138c86b588d` produced both short runs.
A separate boundary test found that the first implementation selected
the alternate internally even when a one-second timeout would reach
the guard. No alternate output followed and the counter stayed at zero.
The [next build](build-split.json) at
`168b904aa9d0a5e1f3c60435ce3551427fc433ce` checks the guard first.
The [regression test](group19_test.go) checks the microsecond before
that boundary, equality and one microsecond after it. None of the 84
planned cases reaches that timeout boundary. The short series matched
again on macOS. The later build can also run each large source separately.

The closed-form [checker](check19.py) was written from the plan by
another assistant on the same team, without consulting the sender
or its output. It verifies order, every public field, byte counts and
arithmetic. It cannot authenticate where a run occurred or prove
that a third party actually processed the data. The [build script](build19.py)
checks four pinned sources and renames only the previous gate's main
entry point in its private module.

The paths and permission renewal outcomes are local inputs. The
experiment does not discover neighbours, read a live registry,
establish an initial grant or measure how long a revocation takes to
reach a node. Frames stay in memory. All roles share a process and
the team operates all hosts. There is no independent implementation,
physical network test, measured path latency or IPvX 1.0 acceptance here.

## Reproduce

From this directory use Python 3.13 (standard library) and a local
Go 1.26 toolchain. The recorded builds used Go 1.26.4. No downloads,
network configuration or special privileges are needed. Start with
a fresh output directory and a temporary filesystem that can hold
the destination and build files.

```sh
set -eu
work=$(mktemp -d)
python3 -I -S -B build19.py "$work/build"
python3 -I -S -B -m unittest discover -s . -p 'test_check19.py'
"$work/build/group19" short > "$work/short.jsonl"
cmp short.jsonl "$work/short.jsonl"
python3 -I -S -B check19.py short "$work/short.jsonl"
python3 -I -S -B check19.py large large.jsonl
```

The large run writes up to 1,000,000,000 bytes at once and roughly
20 GB in total. Run the following separately if resources permit.
Keep failed and interrupted output under separate names. An incomplete
series does not qualify as a complete result.

```sh
"$work/build/group19" large > "$work/large.jsonl"
python3 -I -S -B check19.py large "$work/large.jsonl"
cmp large.jsonl "$work/large.jsonl"
```

## Offline kits

Create both archives from a reviewed checkout. The first is a source
reproduction with no result files. It contains project code and tests.
It cannot serve as evidence of an independently authored implementation.
The other contains the reviewer's arithmetic checker, tests and a
digest of the exact source archive. The inventories are unsigned.
[Project rights and dependencies](../../README.md#content-and-dependency-rights)
remain unchanged.

```sh
work=$(mktemp -d)
python3 -I -S -B export19.py "$work/kits"
unzip -q "$work/kits/stream-019-source.zip" -d "$work/source"
(cd "$work/source" && sha256sum -c SHA256SUMS.txt)
python3 -I -S -B "$work/source/experiments/stream-019/build19.py" "$work/tool"
"$work/tool/group19" short > "$work/short.jsonl"
```

On systems without `sha256sum`, use `shasum -a 256`. Keep the review
archive with the reviewer. Record the first submission and its digest
before any retry. Compare only the submitted data with local tools.
The two larger halves can be produced separately with `group19 large-1`
and `group19 large-2` and checked using the same two series names.
Concatenate in source order for the full check. Each half requires
exactly 12 records and the combined series requires all 24.

```sh
unzip -q "$work/kits/stream-019-review.zip" -d "$work/review"
(cd "$work/review" && sha256sum -c SHA256SUMS.txt)
(cd "$work/kits" && sha256sum -c "$work/review/source.sha256")
python3 -I -S -B -m unittest discover -s "$work/review" -p 'test_check19.py'
python3 -I -S -B "$work/review/check19.py" short "$work/short.jsonl"
```
