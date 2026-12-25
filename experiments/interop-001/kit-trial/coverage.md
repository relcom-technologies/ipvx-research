# Part C. Could you build a whole node from the kit?

Judged from the kit alone. "README 0.2" is `docs/proposals/bcp-0.2/README.md`, "BCP 0.1" is
`docs/proposals/bcp-minimal-0.1.md`, "wire-format", "profile.json" and "contract-views.json" are in
`docs/proposals/bcp-0.2/`, "roadmap" is `docs/ipvx-roadmap.md`. Note numbers refer to `notes.md`.

| # | Topic | Verdict | What the kit gives | What is absent |
|---|---|---|---|---|
| 1 | Frame layouts, signed strings | enough | wire-format: all seven kinds with offsets and signature inputs; README 0.2 §5 | Outer message ID of RECEIPT and ERROR (note 12); one order of framing checks (note 5) |
| 2 | Starting and answering a session | partly | wire-format `handshake`; `profile.json` `constants`: pending 5 s, session 300 s, one HELLO per second; README 0.2 §4 | Who starts (`experiments/route-005/README.md` step 1 only schedules "let the left node send HELLO"), crossed HELLOs, resending, replacing a live session |
| 3 | Checks before the first HELLO | partly | README 0.2 §2: conditions for a state snapshot | The decision about the neighbour: roadmap items 2, 4, 6 point to a web draft and say "Coverage of the revised pre-session decision remains open" |
| 4 | Route announcements and choice | partly | wire-format `route`; README 0.2 §4: 30 s signature, 5 s local age, ranking; `experiments/route-001/README.md` | Refresh interval (lab schedules only), withdrawal message, export rule, which of two announcements is newer, one ranking (note 17) |
| 5 | Forwarding, receipts, errors, journal | partly | README 0.2 §6; BCP 0.1 §9, §10; `experiments/stack-003/README.md` "Storage contract" | When to send ERROR and with which code, one retry schedule (note 16), what a relay must keep over a restart |
| 6 | Key rotation, revocation, old sessions | partly | README 0.2 §2, §3: epochs, revocation in L; BCP 0.1 §7: session states; `experiments/stack-004/README.md` step 6: "discard prior sessions" | Whether a session outlives a checkpoint change (experiments only), packets in flight during a rotation, how a new key is registered |
| 7 | Reading the registry | no | contract-views.json: read ABI, "interface specification only, no deployed contracts" | Addresses and code hashes (without them no `profile_id`), storage layout, events, write calls, a way to find rule IDs |
| 8 | Finality and light client | no | README 0.2 §1, §2: own Geth and Lighthouse pair; "`verified-proof` исключён из 0.2" (excluded from 0.2) | Published trust checkpoint, light-client profile (linked from the roadmap, not in the kit), consensus proof format |
| 9 | State over the native link without IP | no | `experiments/bootstrap-001` to `bootstrap-006`: lab statements by test witnesses; "It does not implement native blockchain consensus" (bootstrap-001) | Transport of real state and proofs; bootstrap-002 "cannot carry general zones or arbitrary networks" |
| 10 | Names | partly | `experiments/name-001/README.md` "Root and proof bytes": proof check complete | Registration ("These issuance rules are a model"), finding the root, fetching a proof ("No fragmentation or transport extension is assigned here") |
| 11 | Application stream | partly | `experiments/stream-001`, `stream-002`, `stream-006` (opening), `stream-008` (final ACK), `interop-008/client.md` | One chosen profile, link keys ("Real deployments would need authenticated private key establishment", stream-002), source of grants, congestion control, application interface ("a test API, not an OS socket ABI", stream-001) |
| 12 | Compact records | partly | `experiments/compact-001` to `compact-003`: record, recovery, READY layout | Agreed carrier for READY: "There is no assignment of an EtherType, protocol version or BCP message type" (compact-003) |
| 13 | Limits, versions, identifiers | partly | `profile.json` `constants`; wire-format `unknown_extensions`: "reject"; README 0.2 §4: EtherType 0x88B5 is local and experimental | Version negotiation, extension points, allocation registry, assigned EtherType; `IXR4` is used twice (note 18) |
| 14 | Which document wins | no | wire-format `normative` true, while README 0.2 calls itself "Draft" and says it refines 0.1 | A precedence rule, a language rule, a list separating mandatory parts from experiments |
| 15 | Rights, security contact, conformance | no | `START.md`: "Implementation and redistribution terms remain open"; roadmap "What a manufacturer must receive" item 4 lists them as still required | Licence, vulnerability contact, definition of "conforming"; the linked rights statement is not in the kit |

Result: 1 enough, 9 partly, 5 no. A frame reader can be built from the kit; a node that joins somebody else's
network cannot. The first blockers are rows 7 to 9.
