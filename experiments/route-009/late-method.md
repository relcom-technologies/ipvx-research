# ROUTE-009 delivery of delayed handshake replies

## Before running

Starting revision `1d07534b4af3b811194e5a4d02085fb3a6b6bfa8`. The
five public schedules omit input before a participant sees it. Here the
queue delivers the original signed frame exactly once at a later time.
Only synthetic devices on local pipes participate. No captured traffic,
real keys, external services or interfaces are inputs. Use separate files
and a distinct measurement schema. Do not change the original exercises,
reviewer, clocks, protocol encoding, expected results or five schedules.

A late reply to an earlier attempt should leave the new attempt or
installed session intact. In this experiment a valid superseded reply
must produce `superseded`, no code, no output, and unchanged readiness
and probes. A different refusal may still preserve the link. Report the
outcome and the disposition separately. By inspection the Go receiver
may report `reject` with `AUTH_FAILED` instead, because it compares its
current HELLO before the local attempt check. Start with the unmodified
workers. Record the first mismatch before any implementation changes.
Never turn an authentication failure into permission to install a session.

## Matrix and clock

Use the 42-node queue with the `single`, `passive` and `cross` restart sets.
Remove the intentional ingress omission. Delay just the first post-restart
CHALLENGE or just the first post-restart CONFIRM on link 7–13. Node 13 is
the initiator in passive, node 7 in the other two. Preserve all other
ordinary delays (100 microseconds), timers and per-device event order.

| Phase | Delivery in model microseconds | Condition |
| --- | ---: | --- |
| pending CHALLENGE | 23,700,650 | HELLO 2 sent, before its answer arrives |
| pending CONFIRM | 23,700,750 | CHALLENGE 2 sent, before its confirmation arrives |
| installed | 23,700,950 | after the second confirmation and its short ROUTE |
| forwarding | 25,410,000 | after the first post-recovery exchange and before the next |

The first HELLO leaves at 20,500,500. The retry leaves at 23,700,500.
Normal arrivals of the first CHALLENGE and CONFIRM would have been at
20,500,700 and 20,500,800 respectively. All late deliveries fall inside
the original five-second local lifetime. The forwarding case must cover
both directions with sequenced traffic before and after the late input.

## Acceptance

Run a Python control and both Go/JavaScript placements for each of the
18 cases. In each mixed run use separate processes and fresh temporary
keys. Do not tell a worker which frame or time was selected. Require
36 mixed recordings, 216 exchanges, 48 OS-confirmed replacements, 72 clean
final exits and 3,024 distinct public keys across the mixed runs. Keep
the control runs separate from these counts.

Replay the data after exit. Check timing, ingress and disposition, validate
the delayed frame independently at its actual arrival and compare its
binding with both attempts. Require receipt on the intended link, a
single superseded decision, no other input loss, no response to the late
frame, matching public control samples and normalized histories with a
fresh Python run, and the same session at both ends. Check the return
ROUTE and both DATA and RECEIPT in both directions on that session.
Keep refusal checks, route choices and endpoint evidence in the replay.
An unexplained divergence fails the trial. Preserve failures and state
a revised hypothesis before repeating them. A data file cannot establish
internal state, live plaintext, authorship, process death or physical timing.
These finite schedules do not establish convergence for arbitrary delivery.
