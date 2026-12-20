# STACK-007 · Loss with eight requests outstanding

Experimental extension of [STACK-006](../stack-006/README.md). Use its
isolated Linux fixture, limits, issuer, withdrawal rules and role matrix.
Keep the older experiment reproducible. Do not change BCP 0.2 or infer
independent authorship from the two languages.

## Plan before measurement

Use fresh registration, four sessions and eight signed advertisements.
Close all command pipes at activation. Keep the 512-chunk route renewal
schedule, one-second retransmission timer, eight-request sliding window
and the 60-second limit. Each trial runs alone in a disconnected
container on one CPU with 384 MiB of memory. Stop the series on an error.
Record failures and the revised hypothesis before any repeat.

1. Let k be 32 or 3,906 chunks for 8,193 or 1,000,000 bytes. Do not drain
   before chunk k+1. Require that its first send overlaps an earlier
   unconfirmed chunk. R forwards both directions normally through k.
2. On R, use independent counts of authenticated DATA and receipts. For
   the next four requests, forward DATA and suppress their four return
   receipts. For the following four requests, suppress DATA. Exit after
   all eight suppressed transmissions, regardless of the order in which
   the two sockets became ready. Either leave R's links up or lower them.
   Do not send a failure command to any endpoint.
3. Before retry, require exactly eight outstanding chunks with one attempt
   each and a contiguous confirmed prefix of k chunks. Retry each once
   after its own timeout, starting with the oldest. Use S for all eight,
   preserve message IDs and request hashes, and require fresh packet IDs.
   Verify four exact duplicates, four new deliveries and eight valid
   receipts. Require completion of this window within two seconds of R's
   last decision, before any issuer update. Measure first recovery and
   full recovery separately.
4. Pause at k+8 confirmed chunks. Either withdraw at 5,120 bytes in
   short trials or advance the same signed registry, renew sessions,
   complete the file and test withdrawal at S and the source. Require
   endpoint statements and matching digests on completion only.
5. Check every issuer and data frame offline, both link directions,
   signatures, per-port order, link totals and zero kernel drops. The
   eight missing transmissions are intentional decisions in R. Expect
   196 data frames for early stops, 307 for short completions and
   31,383 for large completions. Require all 14 renewal rounds on each
   large transfer.

Use both senders, both Go relay assignments, both faults and both
withdrawal schedules at 8,193 bytes. At 1,000,000 bytes use both senders
with Go as R for carrier loss and as S for silent loss. The loss is
scripted. These tests do not establish production convergence bounds.

## Results on 2026-12-18

All [20 trials](evidence) at [8ae855d](https://github.com/relcom-technologies/ipvx-research/commit/8ae855d6f22f759a4c483b3e86339ad360c25715)
met the local criteria. The sender still had six earlier unconfirmed
chunks at its first affected send in each short run and seven in each
long run. At the first timeout, eight requests awaited an answer. The
receiver already had four of those chunks. It reported four duplicates
and delivered the four missing chunks once. All eight receipts arrived
on S before any issuer change. Eight early withdrawals stopped both
endpoints at 5,120 bytes without a signed result. Eight short and four
long transfers completed with signed results.

| Source | Go relay | Failure | First receipt via S, s | All eight, s | Completion from start, s |
|---|---|---|---:|---:|---:|
| [Go](evidence/a-r-carrier-refresh-1000000/report.json) | R | carrier | 0.993913 | 1.015194 | 17.350884 |
| [Go](evidence/a-s-silent-refresh-1000000/report.json) | S | silent | 0.949783 | 0.977658 | 17.063543 |
| [Python](evidence/b-r-carrier-refresh-1000000/report.json) | R | carrier | 1.014855 | 1.045472 | 17.209891 |
| [Python](evidence/b-s-silent-refresh-1000000/report.json) | S | silent | 1.001409 | 1.029650 | 16.876975 |

Recovery times start at R's last decision. Each retry timer starts
earlier, at its own original send in whole milliseconds. Each large
transfer recorded 35,291,658 Ethernet bytes summed across data links
including both hops, handshakes, advertisements, receipts and the final
probe. Fourteen route renewal rounds and two replacement sessions were
observed per transfer. Both endpoints signed the same 1,000,000-byte
manifest. After withdrawal S refused the queued probe and the source
could no longer select a path.

Go and Python checked all 129,556 data-link and 336 issuer frames.
Timing, application counters and the outage are local observations.
The checks authenticate packets and statements without decrypting the
recordings. One administrator operated the issuer and all devices on
one Linux kernel. The contributors are shared across implementations.
No live finality, physical router, independent reproduction or 1 GB
network result follows from this exercise.

## Reproduction

Use the [STACK-006 procedure](../stack-006/README.md#repeat-the-isolated-test)
with these changes. Extract revision
`8ae855d6f22f759a4c483b3e86339ad360c25715`. The measured ARM64 Go binary
has SHA-256 `67b0e7f92bdb0963225d97af0207a6d0507642f23e56baa51b52117bfbcd1f18`.
Include `experiments/stack-007/window_peer.py` and
`experiments/stack-007/window.py` in the input tar in addition to the
STACK-006 files. Replace only the command's Python entry point with
`experiments/stack-007/window.py`. Use the same five arguments.

Run the following offline from a checkout containing the results.
The short trials include the data and issuer captures in Git. For
long transfers the default checks cover the issuer and report only.
For full replay export `IPVX_WINDOW_CAPTURES` as the absolute path of
the separate archive's extracted `evidence` folder before testing.

```sh
python3 -B -m unittest discover -s experiments/stack-007 -v
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run TestEthernetWindow -count=1 -v ./...)
if test -n "${IPVX_WINDOW_CAPTURES:-}"; then
  for trial in "$IPVX_WINDOW_CAPTURES"/*-1000000; do
    python3 -I -B experiments/stack-006/verify_duplex.py --window "$trial" || exit 1
  done
fi
```
