# Active router · Capacity within one session horizon

## Procedure before trials

Use the [active router](active-method.md) at
`4ec00f95fd0d2e3aee71a48ea878ac2a7d006fe1`, module SHA-256
`e8d0e9b793ff814c2b2aca5e70bf3fb80f3d0f031106e5678d58533118aad43b`.
Keep the [port rules](port-exercise.md), the pinned static policy and
the exclusive 200,000,000 microsecond horizon. Use newly generated
test identities for each case. Reopening a guest in a case keeps
its credentials and checkpoint. These are isolated component inputs
on a simulated clock with one operator. No live interfaces or registry.

1. Let node 7 send all 63 eligible discovery probes to 13, the first
   at 100,000 microseconds and then every 3,200,000. Withhold replies
   until the last attempt. Deliver CHALLENGE 1 and 62 once each before
   the current reply. Expect two superseded decisions (one elapsed,
   one in time), then matching installation on both sides.
2. Keep 13 running. Send 200 HELLOs from 7 exactly a second apart,
   starting at 100,000. Reopen only 7 in recovery before each further
   attempt. Complete the first and last exchanges. Withhold intermediate
   confirmations except for 2 and 199, delivered once before 200.
   Expect both to be superseded. Deliver a sequence-two announcement
   signed on the first session at its origin, delayed for 20 seconds
   while the next session is pending. Require admission on the first
   session then on its eventual successor.
3. Repeat the same 200 attempts with all confirmations delivered.
   Require a fresh session and a signed sequence-one ordinary
   announcement admitted on each. In cases 2 and 3, every replacement
   must produce a direct return accepted by the provisional initiator.
4. Start 7 in recovery. Emit both port probes on each of 63 ticks
   starting at 400,000, with no replies delivered to those probes.
   Present 200 newly initiated HELLOs from recovering instances of 13,
   one per second starting at 400,000 after any timers. Require 200
   preference decisions. Present one more fresh HELLO 100,000 later.
   Require a spacing refusal after the 326 accepted local and peer
   HELLO records. Neither this refusal nor preference can end the port.

The other link is empty throughout. Ordinary admission is observed
by a signed ROUTE producing `hold` without output. Preserve the first
terminal position in each case. The original passive observer has
room for only 16 HELLO and 16 session proofs per port, so expect a
stop on the 17th HELLO on a busy port. Keep the first evidence and
state a revised prediction before changing the implementation.
Repeat the [clock checks](active-clock.md) and 69 ordinary omission
and delay trials on a successful replacement build. No result here
can establish an unbounded lifetime, real throughput, support for an
arbitrary input stream or independent operation.

## First observation and revised prediction

[First output](active-window-first.json) at
`f5faf6af758e848f87ea77d6c988036069186ab4` has digest
`59efe366dbd8348141a4a24310e8e49a907048397091e55e7fdd42da9eeaabc5`.
The original image stopped in all four cases. Times below are local
microseconds. The separate 48 clock controls still passed.

| Case | Node | Event | Time | Diagnostic | Earlier HELLOs on that port |
| --- | ---: | --- | ---: | ---: | ---: |
| discovery | 7 | send to 13 | 51300000 | 171 | 16 sent |
| pending | 13 | receive from 7 | 16100100 | 207 | 16 received |
| renew | 13 | receive from 7 | 16100100 | 207 | 16 received |
| crossed | 7 | receive from 13 | 12400000 | 207 | 4 sent and 12 received |

Both diagnostics include check 7, capacity. The reader checks HELLO
capacity before verification of the new signature. These observations
do not establish an invalid signature or a rollback.

Before retrying, keep the passive reader unchanged. Store the complete
active history in two fixed tables shared across the ports, with the
original port and direction on each binding. There are at most 63
timers per port and 200 admitted incoming HELLOs per device, hence 326
HELLOs in the stated horizon. With one new CHALLENGE per HELLO this
also bounds the reply records. Reserve space for a further check at
the limit. Reject excess records before committing. Keep no history
across a guest restart. Reconstruct the verified 248 bytes using the
fixed registry, epochs, expiry and both original nonces. Keep the
original session ID, timestamps, duplicate checks and exact predecessor
lookups even after five seconds. Never use a history entry to select
a session. Keep the 256 KiB memory and 128 KiB stack limits.

Expect completion of all four cases with 2, 3, 200 and 0 holds,
respectively. Require four superseded decisions across the first
two cases, 200 direct returns across the middle two, and a final
spacing refusal in the fourth. The bounds assume one timer per
eligible port per tick and the specified queue behaviour.

## First complete run and comparison plan

Build `cbd15e2731986f0488fcabfd6b3e7e1486b833c9` produced
246,305 bytes with SHA-256
`0807f8141cb648c75f820dded1a4491e176e4dbd9bf7d5968423e733d25a1034`.
The [four completed cases](active-window-repeat.json) matched the revised
prediction. All 48 clock results and the 48 signed admissions matched
the earlier image. The full HELLO table still allowed verification of
the final spacing refusal. At most 200 CHALLENGE entries were exercised
in one instance. The capacity of that second table is 326 by construction.

Before the next run, compare the same four inputs under each of four
placements, in node order 7 and 13. Use two WebAssembly guests, each
mixed pairing with the [JavaScript implementation](router-js/router.mjs)
and two JavaScript routers. Expect identical ordered events per case,
including every component boot, and 1,344 distinct public keys over
16 cases. These tests use new in-memory instances for reboots. They
do not measure shutdown of operating system processes.

For each event compare node, operation, peer, microseconds, input,
readiness, probe list, idle flag, disposition, code and ordered outputs
with their peers. Represent a frame by its kind and byte length, adding
session ordinal and sequence for ROUTE and session ordinal and null
for replies. Number session IDs starting at 1 in order of appearance
across both peers, input before output. Compare the arrays directly
and report SHA-256 of their compact JSON for repeatability. Do not
compare fresh signatures or random bytes for equality across runs.
Both implementations and test drivers belong to the same operator.

## First comparison, then a reader with the task alone

At `3c1f91676abdbf7b2f86ae34e08cd2132b59eb59` the four placements
[agreed](active-window-results.json) at every one of 3,075 event
positions. The test counted 1,344 distinct public keys. At
`6e97f8e767df0d17bad45e4d438b324ebb189f04` an additional internal
agent received only the extracted component task. Its input ZIP
had SHA-256 `20276a9e62aa92de521540522a30b1b93ae81dfbd0962060eceba5aa3ae4e3f1`.
It wrote a [Python exercise implementation](window_supplier.py)
with SHA-256 `bf2eb513dc98829c38e05ef204d9078b358c3eb4b44bdd8b868a4aeac4271f87`
before the first trial. The four answer files matched directly,
including the byte lengths 9,307, 56,993, 97,222 and 46,423 in
case order. This program builds and verifies the scheduled frames
using Python 3.13 and cryptography 50.0.2 with checks enabled.
Keep it as a frozen example limited to its self-generated cases.
It does not cover both-port readiness, general refusal handling,
DATA, RECEIPT, process or disk persistence. This is a separate
reading of the task under the same operator.

The implementer interpreted `prefer` as an admitted HELLO for
spacing and `hold` as applicable on first boot too. Clarify both
in the task and repeat with the original Python bytes, WebAssembly
and JavaScript. Expect no change in any answer or comparison digest.
Repeat in the isolated PR job. Do not mix the supplemental exercise
with the original port-v1 queue or the signed observer task.

## Clarified task repeat

The example from `e7a1353341c3c78061e22de690721a2a4da8faa8` reproduced
all four answer files for the clarified task, byte for byte, with
fresh keys. This result includes the unchanged Python source, two
WebAssembly instances, two JavaScript instances and each mixed pair.
The [queue comparison](active-window-queue.json) retains the digest
of every recording from the 69 process trials using the larger
history. Each was also reviewed again after extraction. The bounds
and ownership limitations above still apply.
