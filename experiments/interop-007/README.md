# INTEROP-007 · Replacing a transit router from the distributed manual

## Procedure before comparison

Can an implementer build a forwarding component from a manual, pass
recorded traffic unchanged except for hop fields and take over a relay
on **both** active and failover paths? Use the public input kit from
`54f3617503acee72341d9e2a3e4afd566001ff8b` (SHA-256
`5ca160fe103b0e8c8896d1d911f637491d9e43edf3ab26f99e8e83a84ab20ef4`) plus the
[relay interface](relay.md). Supply only those documents and inputs to
a fresh assistant context writing the C99 core. Keep the Go and Python
sources, answers, reviewer feedback and new cases away from it until
its first program has been saved. Enforce separation by instructions.
Use separate work for the host adapter, case generator and replay.
This is one team under one operator. It cannot certify independent
authorship or satisfy the multi-operator acceptance exercise.

1. Save source digests before comparison. On the host and Linux ARM64,
   compile with strict C99 warnings and OpenSSL 3. Compare every
   creation, renewal, expiry decision, rejected frame and forwarded
   byte digest against a separately prepared reference. Include
   valid link authentication on malformed records, directional
   replay checks, grant boundaries, a short final chunk, reverse ACK,
   an alternate path starting away from zero and irrevocable failure.
   Repeat with a fresh seed. Reject any output write on failure.
2. Replay all ten short [STREAM-003](../stream-003/README.md)
   captures offline. For all twelve interior nodes test the output
   against each available next ingress including its new link MAC.
   Identify deliberate holds at node 7 separately. Account for all
   arrivals. A routing decision cannot establish endpoint decryption.
3. For live local trials use the STREAM-003 setup, timers, capture
   rules, 42 logical nodes, 52 private Ethernet pairs, 14 workers,
   single controller, synthetic identities and ordered delivery.
   Replace the forwarding decisions at **4** on the primary and
   **27** on the alternate with the new core. Both nodes use a small
   Python adapter for inherited sockets, local grants and recording.
   Leave 7 on Go for the original fault injection. Node 1 runs the Go
   endpoint and node 2 runs Python. Swap source and receiver for
   each short fault. Reversing the source changes both transit roles.
   The new relays receive no content keys or fault instructions.
4. Use a disposable read-only Linux ARM64 container for each trial.
   No mounts from the host, external network, deployment, wallets
   or real keys. Limit the container to 4 CPUs, 2560 MiB of memory,
   192 tasks, 1400 MiB temporary filesystems and 220 seconds.
   Run the compiler separately. Drop capabilities before the traffic
   phase. Require no network-layer addresses or routes, all carriers
   up, zero reported drops and private interface cleanup.
5. For 40,961 bytes first test `prefix1`, `prefix4`, `prefix7`,
   `ack` and `final` with source 1 then 2 for each. Compare the
   complete traces again before two 1,000,000,000-byte trials,
   source 1 with `prefix7` then source 2 with `final`. Require relay
   termination, automatic retry on the other path, a replacement ACK
   within two seconds of the original attempt (seven for final),
   no duplicate writes, full file hash agreement after reopening and
   the STREAM-003 link, timing and control checks. Match worker
   grants to actual controller renewals and count every forwarded
   record at both replacement nodes. Retain all control captures,
   short ingress records and boundary samples for the large trials.

Stop at the first discrepancy. Preserve failures and amend the
procedure before repeating a failed comparison or trial. Publish
the evidence with limits. The control process, sockets and other
workers remain in the lab. These tests cover orderly retransmission
on one network, without congestion or live registry updates. They
do not establish independent deployment, production key management,
crash durability, a wire allocation, or a release decision.
