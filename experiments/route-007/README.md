# ROUTE-007 · Recovery when either neighbour restarts

## Question and prior diagnostics

Can a router resume communication after losing the state of a session
it originally **answered**? Can two adjacent routers start again together
and agree on one new session? [ROUTE-006](../route-006/README.md)
restarted only initiators. With that rule a restarted responder waits
for a peer still holding the old session.

The [in-memory diagnostics](baseline/README.md) use the offline
fixture code at `fe35164d25136f7f82c50f8f8115a61ef3d11e66`. They
precede the Ethernet procedure. Under the original rule the final exchange
completed after four of 40 individual router restarts. Thirty variants
stopped at an old session rejection and six at an incomplete local peer
set. Letting a replacement open all missing ports gave 40 of 40 in this
model. Two neighbours opening the same link concurrently could still
disagree. The first expanded pair test defined two hooks but inadvertently
left them unconnected. Its 54 results are retained. The corrected
[model](baseline/tie2.py) checks installation of both hooks. It recovered
all 48 adjacent transit pairs and six extra pairs in the model. This
tests a combined change at one synthetic delay. See the [original](baseline/tie-study.log)
and [corrected](baseline/tie2-study.log) output. None of these are
measurements on Ethernet.

## Procedure fixed before Ethernet trials

Retain the [ROUTE-006 procedure](../route-006/README.md#procedure-fixed-before-measurements)
and [public timing parameters](profile7.py) with these explicit changes.
Use the unchanged BCP 0.2 wire profile and state checks. No external
network, host mounts, real registry, wallets or transactions. Run a fresh
read-only Linux ARM64 container for each case in order. Limit each to
4 CPUs, 2560 MiB memory, 192 tasks, 96 MiB temporary storage and 90 seconds.
The cases use separate ephemeral public rosters. Each case starts 42
local wrappers and their routing children at staggered times on 52 private
Ethernet links without IP. The supervisor supplies only startup inputs
and observes. The local wrapper preserves its identity, prebound ports
and checkpoint journal and observes the death of its child by signal 9.
No application or routing secret leaves that local process family.

The initial HELLO rule stays the same. The greater configured port
count initiates, with smaller node ID winning a tie. Use the same
one-HELLO-per-second receiver limit and retry every 3.2 seconds on
unestablished ports. Require startup discards, rate rejections, valid
fresh retries and 52 sessions by 8.8 seconds. Keep the six signed waves
at endpoint ages 6.8 through 21.8 seconds, spaced three seconds apart.
Allow one second per direction per wave, and at most 250 ms delay to
begin a scheduled action. Keep the five-second local route retention,
30-second advertised lifetime and registry snapshot fixed.

### Replacement behaviour

1. Stop the selected routers between waves at 13.6 seconds. Require the
   local wrapper to observe the exit by 13.9. After 6.5 seconds of local
   downtime, start an empty router using the retained checkpoint.
   Never reuse a previous nonce, floor, session or cached route.
2. On restart after a saved checkpoint the router originates a new HELLO
   on **every** missing port at local age 0.4 seconds. To exercise
   simultaneous initiation, leave ingress in the kernel queue until
   this initial batch has been sent. This is a local scheduling rule.
   It uses no information about the identity or readiness of other
   restarted nodes. The same 3.2-second retry policy applies.
3. When a restarted router without a current session receives a signed
   HELLO on a port it normally initiates, it verifies the HELLO with
   the BCP core and records `prefer` in place of a second CHALLENGE.
   The other end answers the preferred HELLO. A neighbour retaining
   an old session must answer a new valid HELLO from either side. Each
   affected physical link must finish with exactly one new session and
   fresh sequence numbers in both directions. The original session on
   every unaffected link must remain intact.
4. A router missing a session rejects a frame for the previous session.
   Record the failure without stopping the other ports. The only such
   accepted observation is a ROUTE discarded with `AUTH_FAILED` that
   the offline verifier binds to that exact earlier session. An
   authenticated suffix received from an established peer while other
   sessions are missing is held locally. Record `hold` without exporting
   it now or later. Require fresh signed announcements after reconnection.
   All other new errors fail the run.
5. For each replaced direction use a disposable receiver to repeat the
   stale-advertisement control from ROUTE-006 with identical UTC and
   fresh replay floors. Old input must remain valid under the former
   session and fail under its replacement, including when the initiator
   changes. These probes are strictly offline.

### Outcomes required before proceeding

| Case | Restarted routers | Required observation | Third choice in each direction |
| --- | --- | --- | --- |
| single | 7 | one link reverses initiator | 11 paths, cost 8 |
| passive | 13 | both links reverse initiator | 11 paths, cost 8 |
| cross | 7 and 13 | competing HELLOs on one link | 11 paths, cost 8 |
| shared | 4 and 5 | one new HELLO rate-limited at 3 | 8 paths, cost 11 |
| branch | 3 and 4 | competing HELLOs on one link | 6 paths, cost 14 |

Require both HELLOs before either side reads the other on the shared
link in `cross` and `branch`. The two sides can transmit at different
instants. Require a single preferred handshake for each such pair.
All replacements must finish by 20.95 except for one link to router 3
in `shared`. That link must reconnect on a fresh retry by 23.95.
In that case require both an old-session rejection and a held suffix
in the penultimate wave.

At endpoint ages 0.3, 8.2, 17.2 and 23.2 seconds attempt distinct DATA
in both directions. Expect an explicit refusal without a packet on the
first attempt. On the second and fourth use twelve paths and cost 7.
On the third use the table. Each successful request must deliver 208
bytes exactly once over seven hops, select a reverse path separately and
complete its receipt within 750 ms of the scheduled DATA attempt.
End at 27.0 seconds. Account for all 104 directional counters, carrier,
zero kernel drops, zero loopback traffic, tap bytes, signed events,
process exits, teardown and C99 framing. Verify public state, session
choices, packet and route bindings in Python and Go. Retain the first
evidence. Stop on any discrepancy and record a revised procedure before
a new trial. A reader repair can be checked on the retained capture.

The trials use one administrator, clock and kernel. The input roster,
ports, degree, fault timings and export direction come from the lab.
Claim no independent operators, host-loss recovery, general solution to
partitions, in-flight loss recovery or release approval.
