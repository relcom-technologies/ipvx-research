# BOOTSTRAP-013 follow-up · When the notice itself is late

In the first series every supplier immediately reported H5, even where
the registry update was missing. Check the cost of this assumption.
Use fresh keys and the same eight-record fixture, both withdrawal
directions, relay 4, local clocks, independent sessions per trace and
a new worker per path. Observe H1 through H5 only. All eight histories
share the original 4500 ms half-open grant lifetime and exact signed
model times. This is a fixed comparison, without a network or civil time.

For each withdrawal direction, run four paths. H5 is issued at 9000 ms
but its signed registry frame is delivered at 10501 on all paths.
The previously installed H4 expires at 10500. Compare these reports
of the latest height from the four time suppliers, starting at 9000.

| Name | Before 9750 | 9750 through 10500 | At 10501 |
| --- | --- | --- | --- |
| prompt | H5 | H5 | H5 |
| split | slots 1–3 H5, slot 4 H4 | H5 | H5 |
| delayed | H4 | H5 | H5 |
| last | H4 | H4 | H5 |

At 0, 3000, 5000 and 6000 deliver H1 through H4 respectively. At
8100 confirm H4. Keep the original queued H1 and stale ticket checks.
Refresh routes at 3000 and 8100. Observe the withdrawal at 9000,
force a worker stop and cold check at 9001, then sample at 9002,
9749, 9750, 10499, 10500 and 10501. At each tick except the cold
check, request a fresh signed round with zero model delay. At each
nonzero tick probe both directions. No other updates or polls.

Compare accepted rounds, closed gates, policy denials, expirations,
authenticated DATA outputs and plaintext delivery at the local receiver.
Record exact offsets of successful probes in the withdrawn direction.
Expect no such sends on prompt and split paths. A unanimous stale view
may keep the prior grant usable until notice or expiry, including after
the worker restarts. Check that the other direction resumes at 10501.
Verify the public signed inputs, decisions and frames independently of
the controller and repeat with fresh keys. Preserve collection failures.
Sampled offsets are neither continuous outage durations nor bounds on
real-world revocation. No change to a live policy or earlier recording.
