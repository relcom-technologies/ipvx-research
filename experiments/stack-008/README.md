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
