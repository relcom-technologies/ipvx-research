# CONTENT-003 · Cold start by browser request

## Procedure before measurement

Can the [CONTENT-002](../content-002/README.md) browser exercise start
without installed name proofs, checkpoint bodies, peer addresses, routes
or sessions at the three participants? Can one corrupt name proof stop
all application traffic before a data session is set up?

Run one isolated temporary Chrome profile per permission worker (Python,
then Go). Keep the same loopback-only HTTP listener, host rules, local
capability, no-store responses, script policy and test page. Permit one
new transfer ID per request. Observe all top-level responses and count
browser DNS transactions for test names. No ordinary DNS fallback,
public registry, wallet, production application or machine-wide settings.

For each eligible request start a fresh disposable Linux ARM64 container.
Use the [STACK-013](../stack-013/README.md) image, CPU, memory, process,
privilege and filesystem limits. No external network or host volumes.
Add the four private links from [BOOTSTRAP-002](../bootstrap-002/README.md)
to the four data links. Require no IP addresses or routes and no drops.
Compare captures with Linux counters on all 16 interfaces and remove
the temporary links before reporting success.

* The provisioned inputs are the public IXP3 (312 bytes), IXP4 (116
  bytes), device keys, slot assignments, test time and resource name.
  These include a pinned initial checkpoint **digest**, witness keys,
  device pins and a successor policy. They do not carry the full state.
  Use the public [INTEROP-004](../interop-004/cases.json) fixtures.
  Give the file containing the updates only to a separate test issuer.
  Do not pass an installed snapshot or the file to the endpoint process.
* On each of A, B and S in that order, issue a fresh IXQ2 challenge
  and check the IXE2 signature and pinned device keys. Send the slot's
  initial IXU2, its IXR4 handover proof and then its second IXU2.
  Use histories 2, 12 and 32. Validate both checkpoints, all name proofs,
  the handover and the local policy. Use each participant's own received
  update. Feed the S records to a separate permission worker starting
  with empty storage. Require D2 before handshake or application traffic.
  Keep R silent. Capture every enrollment and update on the receiving
  interface. Only the issuer and peers get prebound protocol descriptors.
* Use synthetic time 2000000000 for D1, 2000000009 for the planned switch
  and 2000000010 for D2. Preserve browser order and record tap times
  independently of the synthetic protocol clock. A and B share one
  Python process with the relay. The laboratory supervisor controls all
  actors. The issuer uses pre-signed public examples. This does not
  measure consensus, freshness of a live registry or clock discovery.

| Browser action in one tab | Expected HTTP | Bootstrap frames | Data-link frames |
|---|---:|---:|---:|
| First navigation | 200 | 15 | 164 |
| Reload with conflict after chunk one | 409 | 16 | 17 |
| Reload with fresh provisioned inputs | 200 | 15 | 164 |
| Reload with damaged B update | 503 | 10 | 0 |
| Missing host | 404 | 0 | 0 |
| Missing path | 404 | 0 | 0 |

For conflict, trigger delivery of a second IXR4 (history 36) to S only
after the next DATA has reached S. Use a single out-of-band fault trigger
byte carrying no state. At synthetic time 2000000011 require WAIT_SYNC
then REJECT and no file. For the damaged B update, change only the last
byte of B's D2 proof support by XOR with one. Stop before S enrollment.
Expect no article after either refusal, no partial files and no automatic
retry. The third navigation is a new installation, not conflict recovery.

All four successful displays across both workers must match the pinned
document. Verify captures and browser bindings offline. Use Go and
Python to replay the evidence. Both checks share one operator and
authorship. Retain the first failed attempt and record the revised
hypothesis before any retry. The local browser leg uses IP. These
measurements cannot show end-to-end independence from IP or DNS at
other sites or remove the need for local trust provisioning.
