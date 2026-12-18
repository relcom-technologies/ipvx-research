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
