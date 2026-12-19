# STREAM-016 · A signed change between admission and release

A relay has accepted an input and has not yet released its output.
Can a signed local registry change during this interval stop a renewal
or a retry, even when the other seven participants miss the update?
What does the sender learn if **all** eight miss it?

Freeze [STREAM-015](../stream-015/README.md) at
`d06b7c862103c0c86a1edb715229197c790b9f84`. Retain the 42 synthetic identities,
two authenticated IXO3 receipts, loss of a transit site on submission
of the final primary digest ACK, one actual 43,520-byte file per
direction and a separate process at each alternate participant.
All keys here are public fixtures. The two file workers use Go and
Python. Each of six alternate relay processes owns its C instance.
The observer has no extension or retry command. It adds a barrier
for one signed state observation at one relay.

Use private pipes on one host. No live registry, external endpoint,
transaction, wallet, network device, firewall operation or deployment.
Controllers, workers and the synthetic issuer share one operator.
This is a local experiment with the proposal in [profile.md](profile.md).

## Matrix fixed before execution

Run Python as sender 2 first, then Go as sender 1. For each sender
visit the four rows below in order. Within each row run the listed
modes left to right, each with a fresh opening. Thirty trials total.

| Hold after admission | Modes | Gate on the alternate path |
| --- | --- | --- |
| request | same, data, ack | Fourth ROUTE ingress on the outward wave |
| answer | same, keep, data, ack | Fourth ROUTE ingress on the answer wave |
| data | same, keep, data, ack, missed | Fourth ingress of the first repeated DATA |
| ack | same, data, ack | Fourth ingress of the repeated digest ACK |

For ROUTE, authenticate the announcement before the barrier, before
any local grant or onward export. For IXB2 let the C relay authenticate
and construct its next-hop frame, then withhold that output. Receive
a readiness record containing the input and candidate hashes. Only
then issue or reread the projection. Never send the relay a desired
outcome. Require its own release decision and current revision. Log
the state at all eight participants at exit.

- **same** reads the identical signed initial snapshot. It conveys
  no extension of time and never resets an anti-replay floor. Expect
  release in all four controls per sender.
- **keep** advances the checkpoint with both rights intact. The
  pending item still belongs to the old scope. Require explicit
  STALE_SCOPE and no release. No attempt to open a different round.
- **data** or **ack** installs a signed withdrawal in exactly one
  direction at just the holding relay. Check both permissions and
  require POLICY_DENIED even for a frame going the other way.
- **missed** signs a DATA withdrawal but deliberately withholds it
  from everyone. The relay can reread only its pinned initial record.
  Expect release with revision 1. Count this as a limit of local
  revocation, never a successful enforcement of the new policy.

## Expected evidence per trial

| Outcome | Renewal submissions | Local grants made | Bulk crossings | Accepted ACKs | Sender |
| --- | ---: | ---: | ---: | ---: | --- |
| same or missed | 14 | 8 | 287 | 5 | confirmed |
| request refused | 4 | 0 | 266 | 4 | expired |
| answer refused | 11 | 4 | 266 | 4 | expired |
| data refused | 14 | 8 | 274 | 4 | unconfirmed |
| ack refused | 14 | 8 | 284 | 4 | unconfirmed |

An extension granted earlier can later become unusable. Count grants
made, not grants still usable. For a refused DATA retry the second
frame is already in the sender's batch. Submit it separately through
the same first four links and require a second explicit refusal. For
a refused ACK both repeated chunks must already be checked and the
receiver must have closed normally. Reopen and compare both files
in all thirty trials. An existing complete file cannot establish that
a final ACK arrived.

Keep STREAM-015 request, grant and retry deadlines. The first
request occurs at sender age 2.5 seconds. Finish each renewal or
its explicit refusal within 500,000 µs of the observed request.
Require the first decision within 500,000 µs of beginning the local
read or issuance and before the relevant 4 s or 6.7 s permission
boundary. Require each worker's terminal expiry within 150,000 µs
after its own deadline. A sender waiting for the alternate ACK
terminates at the earlier of its original retry limit and alternate
permission expiry, here 6.7 seconds. A late ACK cannot earn success.
Preserve the elapsed samples from issuance, relay observation,
decision and return. Do not equate any of these with chain finality.

Limit each trial to 20 seconds. Stop on the first unexpected result
and preserve available records and the failing stage. Commit any
revised procedure before another series. Offline replay must derive
the actual opening, signed change, notice recipient, held frame,
decision, later traffic, deadlines and file evidence. Include
negative tests for records mixed between trials, altered state,
timing or output. CI replays retained evidence without a timed run.
