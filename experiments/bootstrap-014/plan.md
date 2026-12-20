# BOOTSTRAP-014 · Early checkpoint notice on a local control link

## Question

[013](../bootstrap-013/README.md) measured decisions on a fixed clock.
Does a separate, smaller, signed checkpoint notice close an old grant
while a full update is delayed? What happens to the reverse direction
and what if the first notice is missing? Compare an immediate full update
as well. The goal is to distinguish early knowledge from a speedup due
to packet size.

## Setup before collection

One operator, one host and disposable credentials. No network interface,
system clock change, wallet, live registry or external service. Use two
deployments. In each, four separate child processes model alternative
copies of the same relay with their own ledgers and fresh sessions.
Each child runs its own two endpoints and the real BCP relay with memory
links. The issuer sends actual Ethernet-format control frames in length
prefixed records through private pipes. Only public control bytes cross
this interface after initialization. This is local IPC, without a
physical wire or independent administration.

Commission using 012 with new witnesses, keys and enrollment. Issue H1
at offset 0, H2 at 3 s, both directions enabled. Prepare all four paths
through relay 3 for withdrawal of 1 to 2, then use relay 4 for withdrawal
of 2 to 1 in the second deployment. Hold the H1 ticket, move to H2,
verify the stale ticket refusal and refresh both routes at 3000 ms
as in 011. The setup times are synthetic. Endpoints keep H1.

Arm a common origin on the host monotonic clock after readiness. Measure
nanoseconds relative to that origin. The BCP clock in each event is
3000 ms plus the integer milliseconds elapsed at the start of the event.
Probe 1 to 2 then 2 to 1 at each of 38 target times from 50 through
3750 ms in steps of 100 ms. Measure actual start and finish of each
call and the time of insertion into the memory sink when applicable.
Process control records before the next pair when available. Serialize
each pair with all registry changes. Refuse to treat a clock or scheduler
failure as evidence about authorization.

## Withdrawal and comparison

At or after 1000 ms request H3 with signed offset 4 s from the three
selected 012 witnesses. Traffic continues during signing. Record request
and return time separately. Use the same signed H3 on all four paths.
No later checkpoint is required. Measure sends from return, including
before any notification. Delays below are minimum offsets from return.

| Path | Immediately | At +200 ms | At +700 ms |
| --- | --- | --- | --- |
| full | complete IXU2 | — | — |
| wait | — | — | complete IXU2 |
| push | IXN4 | same IXN4 | complete IXU2 |
| retry | omit first IXN4 at sender | IXN4 | complete IXU2 |

The driver deliberately delays bytes it already has. It does not measure
an intrinsic difference in construction time. On the first IXN4 of each
notified path, reopen the local registry database before the next probe.
Check the remembered target, closed gate, duplicate and eventual install.
A notice carries the existing certificate without the registry material.
It can only withhold forwarding. Full state and ordinary BCP checks are
still required. An earlier refusal during a missing record counts as
unavailable, separately from an installed policy refusal.

## Checks and reporting

Require both directions delivered before the request. Require no
withdrawn output after processing the first verified H3, including
through a reopen. Require an actual observation during the wait for
full state on each notified path and at least one post-install probe
in each direction on every path. Require a policy refusal in the
withdrawn direction and plaintext delivery in the reverse direction
once installed. Record send, receipt, verification and installation
times separately. Report first observed refusal from both request and
issuer return, late sends and blocked reverse packets, sampling delay
and the actual exposure of the wait control. Do not equate observation
with exact refusal onset. Do not require a fixed performance advantage.

Bound the run to 38 probe pairs per path and 4.4 s elapsed after the
origin for each path. Stop at unexpected results and preserve failures.
Replay signed registry material, control events, BCP bytes, timings
and decisions offline. Check IXN4 in Python and Go and repeat with
new keys. Counts dependent on polling phase and scheduling may change.
Host timestamps and the disclosed process topology are instrument
reports. Public bytes cannot establish their truth, private decryption,
physical packet delivery, consensus finality, absence of other traffic
or a production latency guarantee. No network policy is adopted here.
