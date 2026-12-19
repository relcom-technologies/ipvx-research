# ROUTE-009 specification-only implementation trial

## Question

Can a new implementation supply actual transit routers from the
[public task](port-exercise.md) alone? Test the published interface and
its omissions before proposing it for independent use.

## Conditions fixed before implementation

Use the task produced at `8a670df07fd745e8e72d9340718b7ea79da6d969`.
The SHA-256 of exercise.zip is
`cf7b8fab3828b4ce8f0ac8725bce6e3f4c97b0d94e962aff3bd3cafc70124145`.
Keep these input bytes fixed for this trial, including the checkpoint
example. The task contains five files and an inventory. Record the hash
of the first source tree before running it with the queue.

Use a separate assistant context without the earlier conversation.
Supply only the extracted task as project input, Node.js 22 built-ins
and a private scratch directory. The author may write local self-tests.
No access to reference sources, queue, evidence, recorded decisions or
other implementations until the first revision is frozen. This is a
procedural separation in a shared lab. The author and reviewer belong to
one project operator and share a host. Do not count this as an external
manufacturer, independent operator or independent deployment.

The author implements the controller and router. The evaluator supplies
only the trusted queue path, the task, trial arguments and output folder.
Use fresh temporary test keys. No network, external code, wallets, live
services or changes to permissions on other systems. Inspect the new
source before running. Run the five public schedules in task order for
node 7, node 13 and the pair. Begin with node 7 in the first schedule.
Preserve the first failure if any. Record a revised hypothesis before
repeating. Distinguish specification changes from implementation fixes.

Require the published checks without changing the verifier, frozen
digests, physical-exit conditions or clocks. Compare every live result
and file digest with a new data-only series review after the participants
exit. Require 15 accepted trials, 90 completed request/receipt exchanges,
12 controller-confirmed replacements, 20 final exits, 560 matching
observations and 1,260 distinct public keys. Verify the queue's reference
counts and dispositions. Report limits of what the trial establishes.
The evidence itself contains no proof of process death or authorship.

## Additional direct neighbour comparison

After the specification-only trial, retain the first source separately.
Run the five schedules once with JavaScript at 7 and Go at 13, then once
with the roles reversed. Use the original `pair` interface and the same
release of the queue. The 40 remaining nodes, including both endpoints,
use the existing Python implementation. Keep the two participant keys
and processes separate. No participant should be told the other language,
future schedule or expected answers. If an adapter is needed, document it
and keep it out of the frozen implementation.

Require ten new recordings, 60 exchanges, 12 confirmed process
replacements and 20 clean final exits. In each orientation expect 280
readiness samples, 5,452 frames and 11,721 events. Check the two directions
of the 7–13 link using its actual signed transmissions. Require DATA and
RECEIPT from both sides after recovery as well as a verified handshake.
Replay each recording with the original data reviewer. Check fresh public
registrations across the extra trials and keep failures. Do not treat
success as independent external participation.

## Correction to the extra link counter

On review of the first measurement at
`72520a41b0802f702d212cfb103990fdd89e34c7`,
the additional link counter used observations at the entrance to the
queue as delivered handshakes. In this model `rx` can be followed by
`loss` or `drop` for exactly the same message. The participant never
receives such an input. The original reviewer already distinguishes
these events. Preserve the original recordings, hashes and controller
observations.

Before replaying, predict nine transmitted CONFIRMs per placement,
three omitted before the participant (`single`, `passive` and `cross`)
and six delivered. The other three scheduled omissions affect ROUTE.
Expect `both` to have two delivered CONFIRMs, since only its return
traffic is omitted. Require a matching participant receive observation
for accepted inputs. Ignore suppressed HELLOs when matching a challenge.
Exclude lost, dropped or refused confirmations from session selection.
Check all four DATA and RECEIPT transmissions after restart against the
last accepted confirmation. Any loss or refusal of these four invalidates
the trial. Test that excluding the final CONFIRM breaks this check.
The predicted number of completed exchanges stays unchanged.
