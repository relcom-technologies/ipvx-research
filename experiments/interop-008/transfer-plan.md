# INTEROP-008 · Local file exchange plan

The local test is specified on 2026-12-19 before running the long transfers.
It checks file recovery after authentication. Use two fresh local processes,
a supervisor and pipes, with no external interfaces, registry or names.
The supervisor models one interruption and the sender's timeout. Path IDs
0 and 1 designate logical lanes in the exercise.

## Data

The only object metadata for the receiver is a trusted length and SHA-256.
Supply seed `000102030405060708090a0b0c0d0e0f` (16 bytes in hex) only to the
generator at the sender. Concatenate batches in order. At each byte offset B
divisible by 10,240 and smaller than the length, take the first
min(10,240, length − B) bytes from SHAKE256(seed || uint32_be(B)).
Generate the stream again when serving the file. Keep one destination file
and a bounded working set. The test data are public.

| Bytes | SHA-256 calculated before exchange | Unique chunks | Batches |
| ---: | --- | ---: | ---: |
| 40,961 | `d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e` | 33 | 5 |
| 1,000,000,000 | `1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f` | 781,250 | 97,657 |

## Required outcomes

Run both directions with each fault at 40,961 bytes first. Require all
four cases to pass. Then run the two long cases below, one at a time,
allowing 180 seconds per exchange. Keep the large runs outside CI.
Stop on the first discrepancy and retain the result before changing the
procedure. Check disk space before starting each large run.

| Fault | Long case | Small / large byte offset | Required repeat |
| --- | --- | --- | --- |
| `prefix7` | Python → Go | 20,480 / 499,998,720 | Drop chunk eight of the batch. Compare the first seven on lane 1, then append the missing bytes. |
| `final` | Go → Python | 40,960 / 999,997,440 | Drop the final digest ACK. Compare the entire last batch on lane 1 before repeating its ACK, one chunk for the small object and two for the large one. |

For each case require exactly one change of lane. The sender must receive
one ACK for each complete batch. Only the lost final ACK case may emit one
extra ACK at the receiver. Check the digest in the final ACK, then verify
the length and recompute SHA-256 over the reopened private file after
both workers exit. Require exact agreement with the table. No retry may
append duplicate bytes. Record the counters, roles, test code revision
and limitations with the results.

No live relay, independent administrator, congestion, link timing or
withdrawal is measured here. These checks cover one application boundary
of the [acceptance exercise](../../docs/ipvx-roadmap.md#acceptance-exercise).
