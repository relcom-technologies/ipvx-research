# STACK-008 · A delayed completion before relay failure

## Plan before measurement

Exercise the [Go late completion correction](../compact-004/README.md#follow-up-correction-for-late-completions)
on isolated Linux Ethernet. Use the [STACK-007](../stack-007/README.md)
procedure with full frames and unchanged actor timers. Go runs on
source A and alternate S. Python runs on receiver B and primary R.
Build Go from `29aea2f22891fee01b23a16d3cd92faa58a8000b` with the
STACK-006 command. The Linux ARM64 binary must have SHA-256
`217fae77c47ccb822687735af0b8a4c730917b8feb46e17a761cb65e53782f3e`.

After enrollment, close command pipes. R forwards the first DATA, then
retains the first authenticated receipt until a second completion for
the same request arrives. Only A's own one-second timer can cause this
retry. R must see two DATA packets and two receipts, each pair using
distinct packet IDs. Release both receipts in original order on the
same session. The source must accept one completion and count exactly
one fresh duplicate. Require at least 999 ms from activation to the retry
to allow for integer millisecond clock sampling. Require it before 2 s.
The in-process test checks content conflicts and unchanged send credit.

Proceed with the original eight outstanding requests at R's exit.
Suppress four DATA forwards and four receipt forwards. Recover all
eight via S within two seconds of the final decision at R. A refresh
must reestablish sessions and routes before completion. Withdraw the
policy and verify both refusals. Require five suppressed application
duplicates, one agreed endpoint digest, exact link counters, all
signatures and no kernel drops. The pre-failure retry adds four data
link frames. Expect 311 frames for each 8,193-byte file and 31,387 for
the 1,000,000-byte file, plus 18 issuer frames per transfer.

Run the following assignments once in order. Stop on any error and
preserve available capture data before another attempt.

| R link after exit | Application bytes |
|---|---:|
| carrier down | 8193 |
| up, silent | 8193 |
| up, silent | 1000000 |

One operator, one host and synthetic trust. A matching outcome tests
one specific ordering. It cannot determine the cause of the earlier
uncaptured failure or demonstrate behavior on independent hardware.

## Initial series and revised hypothesis

On 2026-12-18 at `cee758af0558ba9ef893e47fdfdd15b8a6d5b708` both
short transfers completed. The 1 MB attempt stopped on NO_AUTHORIZED_ROUTE
in the Go sender. A later actor hit its clock deadline and the controller
did not receive R's result. The preserved [incomplete taps](interrupted)
contain 12 issuer frames and 1,924 data-link frames. There is no final
report or signed completion. Keep this failure separate from the
uncaptured COMPACT-004 error.

There were 477 DATA packets from A (476 distinct messages) and 475
receipt packets from B. Each crossed two links. The first retry was
visible 1,001,729 microseconds after the first DATA. The last tap
record came 5,011,580 microseconds after the first DATA. Only the eight
initial route advertisements appear. The first renewal at 512 chunks
was never reached. This is consistent with the five-second local route
lease expiring under load. The tap cannot identify the precise guard
inside route selection or explain the processing rate.

Repeat **only** the silent 1 MB assignment. Renew after each 256
confirmed chunks in each phase. Expect 15 rounds before failure and
15 after the session change, 31,483 full frames, 18 issuer records.
Keep the five-second route lifetime, initial one-second timeout, loss
schedule, hardware limits, two-second recovery bound and 60-second
actor deadline. Preserve the captures on any failure. A successful
repeat would leave open the need for time-based renewal under variable
load.

## Measured on 2026-12-18

The long repeat used `853342d55a34a4ebbfa59f2f4dd81b217c5ace04`.
The 256-chunk schedule completed on this attempt. All three completed
transfers produced the same digest at both ends of each exchange.
The source counted exactly one duplicate receipt and one ordinary
receipt per unique chunk. The receiver suppressed five duplicate
deliveries per transfer. All eight interrupted requests recovered
before the issuer refresh. Withdrawal stopped the probe at both S
and A. Each completed trial passed C99 parsing and interface checks.

| Completed trial | First retry interval at tap (µs) | Gap between first two R→A receipts at tap (µs) | Eight recovered (µs) | Frames excluding issuer |
|---|---:|---:|---:|---:|
| [Carrier, 8193](evidence/carrier-8193/report.json) | 1001703 | 150 | 1008834 | 311 |
| [Silent, 8193](evidence/silent-8193/report.json) | 1005879 | 219 | 1007341 | 311 |
| [Silent, 1000000, repeat](evidence/silent-1000000/report.json) | 1004791 | 572 | 959336 | 31483 |

Tap gaps use consecutive observations on the same incoming port.
They include scheduling and capture delay. Recovery runs from R's
last decision to the eighth confirmation at A. The long repeat took
21.192377 s from activation to completion at A, with 35,341,286
Ethernet bytes on the data links and 30 route announcement rounds.
The trials differ in processing rate as well as renewal interval.
The shorter interval alone cannot be credited with the success.
All trials used full frames. Compact links with this delay, reversed
roles, physical devices and independent operators remain open.

## Offline replay

Use the [STACK-006 prerequisites](../stack-006/README.md).
The repository includes both complete short traces, all three reports
and issuer histories, and the two incomplete first-attempt traces.
For the completed 1 MB data capture unpack the companion archive and
export IPVX_DELAY_CAPTURES as the absolute path of its evidence folder.
Without that file Python checks the long report and signed statements,
and Go checks its issuer history. Neither claims full replay in that case.

```sh
python3 -B -m unittest discover -s experiments/stack-008 -v
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernet(DelayedReplay|LateCompletion|RenewalInterval)$' -count=1 -v ./...)
if test -n "${IPVX_DELAY_CAPTURES:-}"; then
  python3 -I -B experiments/stack-008/verify_delay.py "$IPVX_DELAY_CAPTURES/silent-1000000"
fi
```

Both replay implementations check the repeated request and receipt
bindings with distinct signed packet IDs and hop sequences. Ciphertext
and endpoint commitments do not reveal plaintext or prove storage.
The test of the interrupted pair checks digests, counts and timing only.
There is no complete issuer history or endpoint result for that attempt.

## Isolated reproduction

Follow [STACK-006](../stack-006/README.md#repeat-the-isolated-test)
with the indicated source revision, Linux ARM64 and Go 1.26.4.
For the initial series use the initial source revision above. For
the long repeat the stacklab binary SHA-256 must be
`b1cae013df7d4894ae0356fc737b2f36876cba45fc65546ab446e0bfb8ff7f99`.
Add the following files to the controller input tar.

```text
experiments/stack-007/window_peer.py
experiments/stack-007/window.py
experiments/stack-008/delay.py
experiments/stack-008/delayed.py
```

Inside that disposable container use the selected assignment, for example

```sh
timeout 90 /opt/lab/bin/python -I -B experiments/stack-008/delayed.py silent 1000000 > report.json
tar cf - report.json transfer.pcap boot.pcap
```

On failure retain any available PCAPs separately, stop and document
the failure. A repeat at a different load may give a different outcome.
