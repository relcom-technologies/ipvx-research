# INTEROP-004 port reader

## Provenance and first run

A Codex assistant wrote this ES module during a single-supervisor lab exercise on 2026-12-19 (Europe/Berlin). The source of the supplied implementation kit was revision `e28da7bd7421c810b8dafd75c74068ba208dd0e1`. I checked the kit inventory with `shasum -c SHA256SUMS.txt` inside the kit. I read START.md, the evidence form, INTEROP-004, BOOTSTRAP-001 through BOOTSTRAP-004, NAME-001, INTEROP-002, the port input and the blank port answer template. Those documents include historical results and discussion of earlier readers. I used no reference implementation, external result file, comparator, network service, private key or other deployment input. The supervisor supplied the requirement for a failed commissioning to reject every event. This exercise cannot establish independent administrative control or real equipment behavior.

The first complete answer was frozen before external comparison. The following SHA-256 values identify the files.

| Item | SHA-256 |
| --- | --- |
| INTEROP-004 cases including the final LF | `2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df` |
| first.mjs and port.mjs at first run | `8040dc39095f8cc75e0056a8aa803031f576f29987340b55cb78f8f5583b4645` |
| first.json | `cd67b742948045aba6be9930928a4f0f1a17fa08aeb71a3d1a67295352d894ac` |

Node.js 22.20.0 on Darwin arm64 used its built-in modules, including OpenSSL 3.5.2 through node:crypto. No build or package installation was needed. Run this command from the reader directory to reproduce the original output on stdout.

```sh
node first.mjs manual/experiments/interop-004/cases.json
```

Before the complete run, I tried two input histories and 39 locally constructed variations containing 87 observations. These included mismatched slots and local pins, altered policy and old frame bytes, out-of-range commissioning times, damaged signatures, damaged name evidence, reordered time, lost clock trust, the inclusive first installation deadline and observation after expiry. I checked the complete output against the empty template for field names, order, digest, one step per event and head format. Across 40 histories and 232 events the reader produced 8 INITIAL, 64 REJECT, 20 WAIT_CERTIFICATE, 12 EXPIRED, 56 WAIT_STATE, 64 ACTIVE and 8 CONFLICT. These counts describe the submission. External comparison was pending when this record was written.

## Decisions and assumptions

- I took the INTEROP-004 ordered procedure as controlling the port throughout its lifetime. I used BOOTSTRAP-004 for the fields and commissioning bounds. The single-shot handover time window governs first installation only. A trusted clock cannot commission before the first signed time, even within BOOTSTRAP-002's five-second tolerance. Commissioning must precede T.
- I rejected zero plan digests and T values for which T + 120 overflows unsigned 64-bit time. I decoded timestamp tokens directly as unsigned decimal integers, including values above JavaScript's safe integer limit. The age comparison uses subtraction. The 1,800-second age limit is inclusive and the end of each name validity interval is exclusive.
- A policy binds the incoming group by hash. Until a certificate supplies its keys, the port cannot test the group's composition or discover a nonzero, incorrect incoming hash. I checked that commitment on every certificate. The old evidence is checked at commissioning and again at the earlier of the event time and T on each eligible event.
- I used BOOTSTRAP-002's fixed topology, owners, epoch and expected slot targets with the local profile and registry. Both proofs are checked separately against the signed root. Every selected Ed25519 signature is verified over the role-specific domain, zero byte and raw body.
- Each history starts with a fresh in-memory snapshot bound to the exact local file, policy and slot. The snapshot includes the old frame, time floor, first retained certificate, conflicting certificate if present and installed successor if present. I serialized the state with node:v8 after successful commissioning and every event, before returning its result. At each of the 92 designated restarts I replaced the working state by deserializing the last snapshot. Provisioning stays local and unchanged. Failed commissioning leaves the port unavailable throughout that history.
- A trusted, nondecreasing observation advances the floor even when the network evidence fails. Time without trust, rollback and observations following a conflict all give REJECT. A valid certificate may remain pending after a bad successor. An unaccompanied successor cannot be saved for later. I compared certified targets before evaluating installation expiry, including when a certificate was already pending. An expired, uninstalled port does not retain a newly offered first certificate. Once installed, an invalid repeat leaves the committed successor intact.

## Limits

The CLI expects a well-formed JSON envelope, integer IDs in JavaScript's safe range and the documented event fields. The input file is read in memory. Restart is a serialization exercise with no process interruption, durable storage, storage fault handling, concurrent access or protection against restoring an older snapshot. The test clock and local trust inputs are assumed. The reader performs no forwarding, network admission, device enrollment or witness operation.
