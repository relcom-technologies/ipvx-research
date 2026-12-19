# BOOTSTRAP-010 · Delayed withdrawal and repair from a public copy

## Question

What happens to the first queued DATA when one relay misses a signed
withdrawal? Can the relay resume the permitted direction from a public copy
after the signing processes have exited? Compare with [009](../bootstrap-009/README.md)
and the [held retry](../stream-018/README.md).

## Procedure fixed before the first run

Keep the existing wire formats. Use one operator, local processes, memory
sinks and an exact synthetic clock. No live registry, network, wallet,
VM or deployment. Test one **experimental local** time limit. For a signed
timestamp T in UTC seconds require 0 <= now_ms - 1000 T < 4500. Clock trust,
time order, the current verified head and matching installed state are
prerequisites. Receiving a duplicate cannot move the deadline. This choice
puts the boundary inside a live session and 500 ms after the second signed
timestamp. It sets no production parameter or protocol requirement.

1. Commission two disposable registries as in 009. In each, use four
   initial approvals and four device pairs. Queue distinct first packets
   at offset zero on separate paths through relays 3 and 4 for every row
   below. Keep the two endpoint views at height one (H1). Only then issue
   H2 at +4000 ms withdrawing 1 to 2 with slots 2,3,4 in one deployment,
   2 to 1 with slots 1,2,3 in the other. Retain the paired capture and
   the complete first votes. Verify the signed identities.
2. Store the complete public H1 and H2 addressed to each connected holder
   using a separate process. Terminate signing processes and discard
   witness homes before repair. The target receives only the scheduled
   updates. No signing authority or implicit trust travels with the copy.
3. At each release verify the still-live packet and session and test
   the ordinary transmit gate. Times below are integer ms since H1.
   Repeat all six rows on each path in each deployment.

| Case | Updates before release | Release | Expected outcome |
| --- | --- | ---: | --- |
| connected | H2 at 4000 | 4499 | STALE |
| unseen | none | 4499 | SENT with receipt |
| duplicate | H1 at 4100 | 4499 | SENT with receipt |
| boundary | H1 at 4100 | 4500 | EXPIRED |
| late | none | 4501 | EXPIRED |
| incomplete | H2 missing last proof byte at 4000 | 4499 | UNAVAILABLE |

4. For incomplete support verify the newer head is durable while the
   installed view remains at H1. On refusal require an empty queue, no
   egress or first delivery. On success check eight bytes and the receipt.
   A stale successful delivery is a result to record even though the
   withdrawal had already been signed.
5. At +4750 ms use a new process to read the opposite holder's public
   copy and supply a complete, verified H2 to each path. Check an old
   H1 then fails with rollback. Require the previous ticket to be gone,
   a new request in the withdrawn direction to fail on policy and a fresh
   opposite packet to arrive. The earlier delivery cannot be undone.
6. Replay the two public registries, packet bytes and ordered updates
   without signing material. Also test both sides of the second deadline,
   duplicate H2, clock faults, no newer decision at expiry, stale installed
   view, damaged or missing cache inputs and inconsistent reports.

Retain the first outcome including failures. Document any necessary fix
before repeating. Public replay checks content and consistency. It cannot
establish actual time, loss on a cable, custody, process ordering or what
a receiver decrypted. This is a local scheduling experiment. Availability
during a long partition, clock synchronization, independent operators,
physical hardware and live finality remain separate questions.
