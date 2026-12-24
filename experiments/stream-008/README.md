# STREAM-008 · One fixed window for a lost final ACK

The [proposal](final-ack.md) covers a timing gap. The legacy receiver
can close six seconds after acknowledging the primary transfer even
though the sender can still retry and accept a replacement ACK.
The new `receive7` mode keeps the verified file available for one
additional second if the alternate grant stays live. It leaves the
sender deadlines unchanged. It is an opt-in experiment.

The [elapsed receiver trial](../stream-011/README.md) used the same
seven-second rule on a local monotonic clock. The [paired trial](../stream-012/README.md)
then let both endpoints keep their own deadlines during relay loss.
The measurements below use the original simulated times.

## Logical clock results

On 2026-12-19 the [Go](../interop-008/ports/peer.go) and
[Python](../interop-008/ports/peer.py) receivers agreed on the following
cases using simulated command times. The 40,961-byte exchanges used
both senders, the C transit library and complete IXB2 frames over pipes.
The table uses the [timeline in the proposal](final-ack.md#synthetic-boundary-examples).

| Time in µs | Receiver after a valid retry | Sender upon receiving the ACK at that instant |
| ---: | --- | --- |
| 6,005,001 | Compared the last byte and issued an ACK | Accepted |
| 6,505,000 | Compared the last byte and issued an ACK | Accepted |
| 7,004,999 | Compared the last byte and issued an ACK | Accepted |
| 7,005,000 | Compared the last byte and issued an ACK | Stopped at its own deadline |
| 7,005,001 | Stopped at its own deadline | No new ACK |

The [framed tests](../interop-008/ports/test_retention.py) also cover
earlier grant expiry, renewal, altered data, quiet closure, partial
recovery and refusal to reactivate. The [legacy tests](../interop-008/ports/test_time.py)
still require refusal at 6,005,001 µs in the original mode.

The [two-chunk test](../interop-008/ports/test_tail.py) supplied valid
last-hop frames to each receiver for 43,520 bytes. The file is the first
43,520 bytes from SHAKE256 of the ASCII string
`IPvX STREAM-008 two-chunk test`. This trial exercised a simulated
neighbour, without the sender or the six intermediaries. In all 24
combinations a matching first chunk advanced the comparison cursor
to 42,240 and left the stored length at 43,520. There was no ACK yet.
Only the matching second chunk before both cutoffs earned a valid final
ACK. A late, missing, repeated or altered chunk could not complete the
exchange. The file stayed byte-identical. Eight additional startup
checks rejected sizes outside the selected profile.

## Reproduce

Use the [port test dependencies](../interop-008/ports/README.md) with
Python 3.13, Go 1.26 and a C99 compiler. From the repository root run

```sh
cd experiments/interop-008/ports
python3 -B -m unittest -v test_time test_retention test_tail
```

All nine new test methods use local processes and synthetic clocks.
The original [STREAM-007 measurements](../stream-007/README.md) used
the six-second receiver. Applying the new rule to real-time workers,
testing delayed submission and validating quiet shutdown under a
renewing controller remain open. No negotiation field or release
status is assigned.
