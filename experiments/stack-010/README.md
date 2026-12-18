# STACK-010 · Network selection through delivery and withdrawal

This test carries the locally selected [BOOTSTRAP-003](../bootstrap-003/README.md)
parameters through the mixed Go and Python stack. The operator supplies
one IXP3 file per trust group over the private local setup channel. Each
device creates its own keys and returns only a fingerprint before setup.
The supervisor may provision each actor once, after receiving its fingerprint
and before any enrollment. The device checks its own slot immediately and
the entire public device roster on each verified state update. The file,
its digest and the issuer keys are never selected by a received packet.

## Plan before measurement

Use the disconnected Linux ARM64 environment, timers, pauses, fixed stream
pattern, loss, rekeying of sessions, signed checkpoint transitions and
completion limits in [STACK-009](../stack-009/README.md). Eight veth pairs,
no IP on them, no host mounts, no wallet, no external network, no more
than one CPU and 384 MiB. Actors drop capabilities before key generation.
Use fresh device and witness keys per trial, with the **same** network
number and registry across trials. Use the SHA-256 digests of the ASCII
strings `STACK-010 network` and `STACK-010 registry` (first 20 bytes for
the latter). The profile and initial predecessor come from the local file.
The Go 1.26.4 Linux ARM64 stacklab binary has SHA-256
`eb0f0127c6048bbdfc90d3aff84b4fc2953ade5dabbc8c3a9f5c182c14b1b4da`.

1. Run the split control first. Pin one founding witness set at A and B
   and another at R and S, leaving all four device key pairs, their slots,
   rights, names, number and registry identical. Each issuer signs the
   same roster and policy for its own profile. Require verified enrollment
   and initial state at all four actors. A and R run Go, B and S Python.
   Attempt a real signed HELLO in both directions on every data link.
   Require eight PROFILE_MISMATCH refusals, eight HELLOs on the taps, zero
   responses, no admitted session or data and exact interface counters.
   Verify the signatures in the sender's profile and verify rejection
   under the receiving profile. The tap order and interface counters
   identify the receiving link of each broadcast.
2. Run the six [STACK-009 assignments](../stack-009/README.md) in the
   same order with one matching IXP3 file for all four devices in each
   assignment. Check challenges, proofs, the three signed states, all
   hop signatures and the endpoint digests against those local bytes.
   Require two application pauses exceeding the five-second route lifetime,
   eight outstanding requests recovered over S within two seconds of R's
   last decision and final refusal at S and the source. Stop after the
   first unexpected failure. Preserve evidence and record any revised
   hypothesis before another attempt.
3. Recheck the six successful histories with both readers and try each
   of the other five pin sets in place of its own. Reject all 30 directed
   substitutions. Test manipulation of the report, enrollment roster and
   signatures separately. The pinned control and the successful trials
   are distinct measurements.

A single supervisor simulates local owner approval and supplies the
clock and test witnesses. Signed endpoint statements bind the profile
through the checkpoint digest. The bundled local files allow reproduction
of the experiment only. Separate owners must authenticate their own local
settings. There is no independent operation, production trust root,
witness rotation, native chain finality or new protocol assignment here.
