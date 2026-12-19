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

## First observation and revised hypothesis

With the original Go and JavaScript workers from
`1d07534b4af3b811194e5a4d02085fb3a6b6bfa8`, run `single` with a
delivery at 23,700,950 microseconds for each reply type and both placements.
Python and JavaScript reported `superseded`. Go reported `reject` and
`AUTH_FAILED` for both reply types. All four mixed trials had matching
readiness and probe samples with Python, 12 endpoint deliveries and the
second session on all four subsequent 7–13 DATA and RECEIPT hops. No
rollback was observed. The two Go dispositions failed the criterion.
These are the initial file digests, before correcting any worker.

| Delayed frame | JavaScript node | SHA-256 |
| --- | ---: | --- |
| CONFIRM | 7 | `47d5ac02e66a11ca115b2ff293eeb35ef2fa1d0c3869fd1db42d05c79aef704e` |
| CONFIRM | 13 | `b2bfd1065dba9ab9fc55401c270920ec40670148ccedd6fee872e972a8a974ec` |
| CHALLENGE | 7 | `03b5051a69bb8a4f2df87b674aa005c0c4f52c9a25a959d9a6ff68167fae43b1` |
| CHALLENGE | 13 | `72d7dbe9e572e98debd6aa19318e16b3d32f29921fa5063edc9a07eba13da15d` |

The ordinary Go receiver checks the stored HELLO immediately after
signature verification. Its empty or replaced HELLO causes the general
refusal before ROUTE-009 can classify the reply. Predict that separating
the existing signature and envelope checks from the stored-attempt check
will allow the lab router to report an authenticated obsolete reply
consistently. Check signer and port, time, checkpoint, membership and
policy before reporting the diagnostic. A mismatched attempt must
never reach installation. Keep the entire ordinary validation path for
matching input and the original behaviour for all other profiles. Test
that an invalid signature still fails authentication.

## Signature check control

The first negative replay test expected a direct BCP refusal on the late
receive in cross. It failed because replay visits node 7 (the sender)
first. Its outgoing CONFIRM check already refused the changed signature.
The replay wrapper reported the underlying AUTH_FAILED as an unexpected
refusal. Check both errors on that path. Add passive with node 7 as the
receiver to exercise authentication at the delayed arrival itself. Expect
a direct AUTH_FAILED there. Leave the verification logic unchanged.
