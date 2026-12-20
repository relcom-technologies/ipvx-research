# Go and Python neighbours on ROUTE-009 Ethernet

## Procedure fixed before trials

Base `387c770e5ad902e2d7955bb0cda24bdaf54037ba`. The [Python series](ethernet-method.md)
used simulated identities, one operator and private Linux Ethernet.
The mixed queue had separate implementations but pipe-based ports.
Test whether one Go transit child can take either position on the
restarting link and complete all the same exchanges using real clocks
and inherited Ethernet descriptors. Compare observable outcomes with
the recorded Python trials. Fresh keys, hashes and timing will differ.

Keep the previous topology, application schedule, bootstrap, signed
reports, admission checks, control budgets and watchdogs. Use the same
12 cases in the same order per assignment, first Go at 7 then Go at
13. The other 41 nodes run Python. The adjacent Python peer and Go each
take both handshake roles. Change neither BCP nor the existing ROUTE-009
candidate. Build the Go test executable with the local toolchain for
Linux ARM64 and include it in the read-only lab image. Retain the
previous external isolation and per-container limits. No host mounts,
IP on fixture links, wallets, live identities, live registry or external
traffic. Use only the disposable container's private tmpfs for synthetic
key material and volatile files. Never include these keys in evidence.

The Python watchdog still provisions the identity, signs its own
observations and checks process status. Its selected child replaces
itself with the Go executable after dropping capabilities. Pass its two
pre-bound descriptors, public roster, clock origin and local generation.
Require container guards and exact port bindings. The initial local
record is saved once. After a scheduled stop the new process must read
the same keys and checkpoint, with empty volatile state. No external
controller should supply frame bytes, forwarding choices, timer ticks
or a command to install a session. The receiver fixture alone is given
the delay selection. Use the real local clock on both implementations.
Do not infer microsecond expiry accuracy from the Go elapsed-millisecond
checks.

When Go is the delayed receiver, hold the first replacement reply in
the local fixture and deliver the exact bytes at the same local trigger
as Python. Log rx, defer, resume and the resulting decision. Expect one
authenticated superseded response, no output and no port change. Include
a signed receipt from each Go generation binding its event segment, the
checkpoint, executable digest and counts. Check the Go observations
against signed wire histories and the tap after all workers exit.

## Required evidence

Require all [prior Ethernet conditions](ethernet-method.md#acceptance).
Per assignment expect 12 trials, 72 completed exchanges, 24 initial
refusals, 16 process replacements including eight Go replacements,
20 Go generations and 48 final DATA and RECEIPT hops across 7–13.
Each assignment should place the delayed response at Go six times.
Require a total of 2,016 fresh public keys disjoint from the Python
series. Match the baseline's protocol outcomes including session
agreement on all 52 links, old-session controls and one recovery
retry. Keep exact startup retry counts and clock observations separate
from the invariant comparisons. Reject missing or additional Go reports,
unexpected output, incorrect placement, different binary identities,
changed counts and contradictory histories.

Preserve a failed trial and record its cause or a revised hypothesis
before another run. Separate invalid observations from implementation
failures. Only offline replay belongs in CI. The binary and wrapper
share the same synthetic identity and administration. Signed counters
allow consistency checks. They cannot attest which process produced
a key, ran a particular executable or was terminated by the OS. This
does not establish third-party authorship, physical deployment or
adoption of the protocol.
