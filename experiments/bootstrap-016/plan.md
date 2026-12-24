# BOOTSTRAP-016 · Lose the process while asking for state

Local predeclared experiment. Keep the 015 records and tests fixed.
Use simulated time under the 013 assumptions, actual process stops,
a single local SQLite writer and no external network, chain or wallet.
No product, deployment or standards decision follows.

## Questions

Can a relay retain an outstanding withdrawal and its finite request
budget when the process disappears? Can it recover while its own signing
and encryption keys change? Can a new BCP path deliver the permitted
direction after recovery, including after a further restart?

## Setup

Prepare two opposite withdrawals as in 014. Relay 3 mediates the
withdrawal from 1, relay 4 the withdrawal from 2. Start a fresh worker
and database in each of five alternatives per deployment. H1 and H2
are installed. H3 at 4000 ms withdraws one direction. H4 at 5000 ms
continues the same withdrawal and rotates both relay keys. H4 is used
only in the last two alternatives. Do not feed a future update to the
worker before its scripted arrival.

Pin the successor locally before the trial. A new key used to request
missing records cannot authorize forwarding. At H4 require the signed
predecessor, the same network and naming root, the planned keys,
epoch 2 and matching edge epochs, and the same direction of withdrawal.
Preserve the other devices. Require Python and Go to agree on the
completed transition. Four disposable signers under one local issuer
produce the test history. This does not test independent consensus.

## Controls

1. **control**. Recover H3 on the first attempt, open a fresh permitted
   path and force a restart. Require fresh time and another new path.
2. **reserved**. Stop after the first durable reservation, before the
   request leaves. Retain the spent number. Check a superseded clock
   report and the retry boundary. Send attempt two, stop again before
   receiving the answer, then install it after time recovery.
3. **spent**. Withhold all three answers. Restart between requests and
   again after exhaustion. Check that no fourth request appears and
   the path stays closed even with a fresh clock.
4. **late**. Hold the H3 answer. Force a restart. Learn H4 and switch
   the provider's expected credentials. Check that the old signed request
   fails the new binding. Install late H3 as history only. Request H4,
   stop before the answer, recover, then restart once more after H4.
5. **refetch**. Omit the H3 answer entirely. Learn H4, reacquire time,
   recover missing H3 with the planned key and the existing H3 budget,
   then fetch H4 on its own budget. Require the previous device binding
   to fail at the provider.

## Required observations

Stop only the child owned by the runner. Require confirmed process death
before reopening the same database. Reset elapsed time to zero, discard
old time authority and never reconstruct an unsent reservation. Recheck
saved signatures and key bindings. Use fresh signed time challenges with
independent supplier keys. Never open while a signed higher target or
time evidence is missing. Reject rollback. Reserve a number and persist
the next allowed lower time before releasing any request. Use a minimum
gap of 250 ms from the previous upper bound, three attempts per target
and no reset upon key change. Use IXQ5 bytes and ordinary IXU2 records
with an explicitly scoped fourth-checkpoint interpretation.

Exercise both directions with fresh BCP 0.2 sessions on every planned
active data check. Require delivery of the permitted payload, a local
refusal of the withdrawn route and a policy denial. Count closed worker
checks separately from packets. Record the signed inputs, interval,
target, installation, counters, query and response events and public
frames. Independently replay the schedule, time, identities, request
numbers, role of the key, policy and packet evidence. Repeat with
fresh keys. Preserve failed trials and distinguish any correction.

The driver controls all inputs, scheduling, subprocesses and loss.
Synthetic clock readings do not measure recovery latency. A process
stop does not simulate physical media failure or database rollback.
A public replay cannot prove actual process death, clock accuracy,
decryption or absence of unlogged output.
