# INTEROP-008 · Sender-owned deadlines

Repeat the [four relay stops](outage-plan.md) once in the same order,
with the [Linux isolation and limits](linux-plan.md). Keep the same
objects, public fixture derivation with fresh labels, one-shot relay
failure, exact per-case frame and byte totals and 420 interface checks.
Store new evidence separately. Stop at the first discrepancy, retain
partial evidence and document any correction before another attempt.
The earlier experiments retain their simulated timing rules.

## Who decides when to switch

Configure the sender before starting the clock. Give it one start
message. After that, its only inputs are returning ACKs and a possible
extension of the alternate grant. No time, simulated timeout, sending
command, fault indication or completion command is passed to the sender.
It starts its own monotonic clock on start, sends the first batch and
starts the next after each accepted intermediate ACK. It must finish
without intervention after verifying the file digest in the last ACK.

For each new batch with sender start time S in microseconds, set the
first deadline at S + 1,000,000 or S + 5,000,000 for the final batch.
On silence, the sender must retry on the alternate at or after this
deadline and strictly before S + 2,000,000 or S + 7,000,000 respectively.
Keep that last limit for the retry ACK, even after a grant extension.
Only one switch is allowed per exchange. Reject late ACKs, a second
timeout, commands controlling the clock and attempts to reuse a closed
or expired path. Test these rules separately with private pipes.

Both grants start with a 4,000,000 µs lifetime. If still waiting at
2,500,000 µs on the observer clock, extend only the alternate until
6,700,000 µs on each local timeline. Expect this only during the final
ACK loss, after the stop and before the alternate would expire. Require
each participant to check its own grant and keep the original sequence
state. Use actual observer elapsed time for receiver and relay calls.

## Evidence and bounds

The observer starts just before writing start. It records each batch,
accepted ACK and grant with sender time (`at`) and observer time
(`seen`), plus the confirmed process stop, grant request if any and
completion. Require nondecreasing events, 0 ≤ seen − at ≤ 150,000 µs
and completion within 10,000,000 µs of observer start. This tolerance
bounds startup and pipe delays. It never extends a sender deadline.

Record actual elapsed observer microseconds after each link ingress.
Require every group after observation of its batch and no later than
observation of its ACK acceptance or the confirmed interruption. Require
the last primary ingress to match the stopped child's input and precede
the alternate retry. Authenticate every edge and compare the terminal
file, retained prefix and ACKs as before. Expect 1,190 frames and
1,446,662 bytes each way. Check timing independently of the sender
programs and reconcile the observer times with the Linux run duration.

The clocks run inside one disposable container. PCAP times are relative
application observations. They cannot establish why a process stopped,
network convergence, hardware latency, live authorization or operation by
independent parties. The two paths, permission schedule and files are
fixtures. No deployment or change to a standard follows from this test.
