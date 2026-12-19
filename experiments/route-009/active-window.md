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
