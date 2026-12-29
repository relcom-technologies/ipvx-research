# IPvX 1.0 · Work plan and acceptance criteria

[Русский](ipvx-1.0-milestones-ru.md) · [Roadmap](ipvx-roadmap.md) · [Evidence map dated 25 December](ipvx-1.0-remaining-work.md)

**29 December 2026 · Planning revision 3 · Release open.** Any manufacturer must be able to build a compatible OS, router or device from public materials and run it with Relcom offline. This plan updates the order of work. The original [release exercise](ipvx-roadmap.md#acceptance-exercise) still applies. Work numbers below only order the tests. BCP 0.2 and its vectors remain the control.

## What the release delivers

1. A versioned open specification covering addressing, startup, naming, permissions, routing, transport, revocation and recovery.
2. A manufacturer kit with implementation and distribution terms, conformance tests, public vectors, source-independent expected outcomes and operating instructions.
3. Two independent implementations at three independently administered sites. The network can start and operate with Relcom offline, including registry and naming.
4. A reproducible acceptance report covering a new node, a one-billion-byte transfer, loss of a relay, automatic recovery and timed revocation with IP disabled throughout the participating stack.

The first user-facing demonstration is a recoverable price inquiry. The network establishes the scope of permission for delivery. The supplier's application separately demonstrates one durable effect. The acceptance report must distinguish what each party can prove.

**First useful result.** Two organizations and a transit operator can independently reconstruct why a message was allowed or refused, what the nodes knew at that time, and whether a retried task ran twice. A registry address identifies the record controller. A separate verified delegation binds it to an organization and agent. Distinguish an authorized path, observed forwarding, a network receipt and application execution.

**Sequence.** Finish 01. Use 02 for a local control, 03 for the original live-state test, 04 for the independent pilot. Prepare 05–08 in parallel where resources and permissions allow. The first physical link test in 08 can start as soon as equipment is available. Begin the outside reader exercise in 09 early. Freeze the candidate after 05–08 and the pilot review. Run 10 on the verified candidate, then decide 11. Changes to a candidate require rerunning affected checks.

**Start now in parallel.** The owner and editors resolve rights (D1), select transfer profiles (D2), specify registry trust (D3), reconcile normative text and translations (D4), set governance and security contact (D5), agree external participation (D6) and separately authorize the live procedure (D7). Track each decision with a version and date. This plan grants no access, live run, transaction, licence, submission or publication.

| Step | Result | Status on 29 December 2026 |
| --- | --- | --- |
| 01 | Three-site report and matched logs | Running |
| 02 | One effect per test operation, valid alternate only | Local control passed |
| 03 | Observed live cutoff on A, R and B | Rehearsed offline, live NOT_RUN |
| 04 | Three parties can explain one disputed exchange | Needs participants |
| 05 | Planned rotation and emergency revocation tested separately | Two local models, design open |
| 06 | Measured reach and per-router limits | Local model only |
| 07 | Reproducible profile comparison and byte equality | Partial |
| 08 | Physical path and native startup, two separate reports | Needs equipment |
| 09 | External client and router pass shared tests | Needs a team |
| 10 | Two implementations and three operators pass one campaign | Open |
| 11 | Public kit and recorded release decision | Open |

## How to verify progress

Before a run, freeze the inputs, profile, expected outcomes, time and resource limits, clock error, controls and stop conditions. Record the run ID, UTC interval, versions, operator boundaries, input and output hashes, per-node decisions with reason and policy revision, captures, receipt IDs, application outcome and a reproducible check. Preserve failed attempts. Retain private originals and publish only reviewed public extracts. For latency report counts, p50, p95, p99 and maxima when supported by the sample size. Show individual observations for small samples.

A step passes only with the required evidence and reproducible expected outcomes. A contradictory result fails the relevant test. Missing evidence, excessive clock uncertainty or silence alone leave it inconclusive. Record blocked and unrun tests separately. Keep the original result codes of each procedure. Link new results to the project history and update the status before advancing. Never add elapsed time from stopped runs or report a percentage based on documents written.

The [original matrix](ipvx-1.0-remaining-work.md) has 46 development conditions, 18 acceptance items including a reporting rule, four manufacturer deliverables and seven owner decisions. The references below allocate work. Only a scoped result can close a condition. New comparisons guide design and product decisions. They do not silently change the original protocol or acceptance thresholds.

## 01 · NET-002 · Endurance and failure diagnosis

In progress · lab team. [A–J](net-002-vps.md) recorded 15 trials and 12 file transfers. K–S have internal results in [draft 123](https://github.com/relcom-technologies/ipvx-research/pull/123). List the failed B reboot separately from the amended K run with A rebooted. One operator, synthetic registry and TLS over TCP/IPv4.

Keep both stops (1,920 and 3,144 exchanges each way at the last common checkpoints). The second reached 1 h and 6 h. A local pause reproduced the sequence of errors. Its cause on the VPS remains unknown. A fresh T started 29 December at 11:19:30 UTC. The first 1 h and 6 h windows passed, with 2,520 exchanges per direction at their joint checkpoint. The remaining windows are open at this review. Require one uninterrupted 1 + 6 + 24 + 72 h sequence, unchanged processes, 37,080 exchanges per direction including 2,472 via R, 1,236 direct interruptions, 6,179 scheduled renewals per node, matching frame counts, digests and intact journals. Archive failed runs separately. Produce the K–T report, scope of each profile, public verification data and draft review notes.

Mapped items · `0.5-3` `0.5-4` `0.7-7` `0.7-8`

## 02 · Disputed delivery · local control

A buyer agent requests a price from a supplier agent. Lose the network receipt and the signed quote in separate cases. Retry via another router. Place revocation before retry, in transit and after receipt. Identify the permission in each party's verified local state when it made its decision. Repeat the dispute with separate operators and independent records at step 04.

Local control passed · protocol and application teams. Use a harmless synthetic operation, one durable operation ID and a signed result. Compare direct delivery, an authorized relay and a prohibited detour. Delay one neighbour while another is healthy. Separately pause the sender after receipt for 8.6 s and 39 s. A running node must use an eligible alternative within the declared bound. A resumed node must reject expired state, obtain fresh authority and route information and then resume. A missing grant or routing loop must stop that path.

Lose the application reply after commit, repeat via the alternate path and restart B. Require exactly one durable test effect and the same result for a permitted retry. A revoked retry must be refused. Save both application ledgers, route decisions, frame identifiers, network receipts and a control with no usable path. Require zero unauthorized deliveries and zero duplicate effects. This result is specific to the test application.

**Local evidence.** Two runs covered nine scenarios each. Two further sets of 18 revocation cases each produced 13 policy refusals, one refusal due to stale state and four returns of the original signed result. The application recorded no second issue. A node can act on verified revocation only once it observes it.

Mapped items · `0.5-1` `0.5-2` `0.5-5` `0.7-5`

## 03 · NET-001-L · Live registry

NOT_RUN · lab team and owner. Preserve the [registered procedure](../experiments/bcp02-net-001-l/protocol.json) and its [prerequisites](../experiments/bcp02-net-001-l/README.md). Check support for the active chain version, pinned client, contract runtimes, refresh window, clocks, capture and shutdown before a permitted run. Run every baseline case and N07b, N07a, N06 and N08 with the prescribed outcomes. Observe refusal on R itself. Verify both links and cleanup. An offline rehearsal stays separate.

For every change retain submission, inclusion, finality, each local verification and first explicit refusal. Require no forwarding after local verified revocation, including retries, queues and restarts in companion checks. Preserve unrelated authorized traffic while its own state remains valid. Report L1 as measured, with no retroactive threshold. Record loss of fresh state separately from revocation. Keep additional scenarios outside the frozen run.

Mapped items · `0.3-1` `0.3-2` `0.3-3` `0.3-4` `0.3-5` `D7`

## 04 · First independent application pilot

External participation open · two organizations and a separate transit operator. After 02 and 03, agree on identities, delegation, test keys, evidence access, clocks, topology, thresholds and a non-destructive task. Each party runs its own software and keys. Agent Link is a possible participant. Prior offline agreement covers application records only. No live participation is assumed.

Use two preauthorized paths. Stop one relay, withdraw the alternate alone, then revoke the common grant in separate cases. Repeat the lost-reply case. Require a consistent account of authorization, observed path, refusal time and execution count from independently sealed logs before reconciliation. Verify the cutoff against both agreed clocks from submission and finality. Repeat with mutual TLS and equivalent access policy under the same conditions. Include SCION with equivalent policy where available and mark unrun comparisons explicitly. Publish which claims each party can verify, discrepancies, setup and recovery cost. If the comparison shows no extra value, keep that finding and revisit the use case.

**Comparison to date.** With signed application and intermediary logs, an in-memory HTTPS proxy control and the local IPvX exercise agreed on all 96 evidence decisions, including inconclusive ones. The sender alone could not always identify where a retry stopped. No advantage over an equivalently instrumented application has been established. The independent mutual TLS trial remains open.

Mapped items · `0.9-2` `0.9-5` `D6`

## 05 · First contact, authority and key rotation

Design open · registry and client teams. Keep current consent invalidation as a control. Test a new profile separating owner authority from working keys. Compare first contact, refusal and limited access requests without application data. A request grants no transit. Require explicit permission for each direction and every used edge. Preserve a grant during planned rotation only with advance agreement of both parties and a fresh authenticated session.

Change owner or roles, withdraw consent, perform emergency replacement, restart and restore an old snapshot. Require zero reuse of obsolete rights, keys or sessions. Log contract versions, grants, packets, update costs and time to refusal. Compare delegated or witness modes separately, documenting additional trust and all differing decisions.

**Local evidence.** Two models were compared in 96 cases and with 8,192 combinations of directional consent. An in-session key change and restart with real operators remain to be tested. No new key policy is adopted here.

Mapped items · `0.9-4` `D3`

## 06 · Routing and load

Partial · routing team. State the scope of BCP 0.2. With at most four mutual neighbours per node and seven hops, a static tree reaches at most 4 × (1 + 3 + … + 3⁶) = 4,372 other nodes. This bounds reach within that model. Registry size is a separate quantity. Compare flat routing and aggregated advertisements. Recheck the authorized edges at setup. An aggregate cannot grant permission.

Test 1,000, 10,000 and 100,000 directed policy pairs separately from reachable node counts. Vary path length, loops, stale routes, withdrawals, simultaneous updates, asymmetric loss and partitions. Compare choices with a fixed reference for every decision. Require zero forbidden paths, service within predeclared recovery and resource budgets and an explicit refusal when neither path is valid. Save topology, policy set, per-router state, bytes per new root, CPU, memory, losses, convergence and latency percentiles. State the largest passing workload.

**Local evidence.** In the 1,024-node model each node could reach 112 others in the initial topology. The reference agreed on up to 100,000 directed pairs. Range tables took 61.6% less space than flat tables with ordered identifiers and 45.0% more with shuffled identifiers. Signed updates and convergence on operating routers remain open.

Mapped items · `0.5-1` `0.5-2` `0.5-3` `0.5-4` `0.5-5` `0.5-6` `0.5-7` `0.5-8`

## 07 · Transport and operating limits

Partial · transport team. Publish the proposed stream and datagram API, sequence, loss recovery, flow and congestion rules and path MTU limits. Test strict BCP, compact packets and experimental IXB2 separately. Document key establishment, lifetime, peer and path binding and exactly what each receipt proves. Measure setup cost and usable payload at one through seven hops. Compare repeated alternating runs with the same resources and payloads, including ordinary TLS.

Apply loss, reordering, duplication, congestion, key change, missing context, path loss, restart and withdrawal. Require matching file bytes and a stable committed offset, no duplicate writes, bounded buffers and no unauthorized continuation. Save test vectors, file digests, CPU, overhead, throughput, latency and largest receipt gap. An unexplained admission difference prevents a claim of equivalent guarantees. Publish supported profiles and limits separately.

**Proposed interface experiment.** Let two applications use a local OS service for verified names, permission checks, path selection and transport without exporting the node key. A router enforces transit permission independently. Expose a delivery receipt separately from a signed business result. Bind a durable request ID to the caller and content, preserve it across retries and recheck permission before returning stored results. Stop on revocation, expired proof or an unavailable required path. Require explicit selection of native Ethernet or an IP carrier. This is a design to test, not a standardized API.

Mapped items · `0.6-1` `0.6-2` `0.6-3` `0.7-1` `0.7-2` `0.7-3` `0.7-4` `0.7-5` `0.7-6` `0.7-7` `0.7-8` `D2`

## 08 · Physical Ethernet, cold start and names

Physical run NOT_RUN · site staff, operators and naming team. Report two results separately.

1. NET-003 requires three physical devices and two independently confirmed direct cables. Isolate administration. Verify pre-HELLO admission, record unfiltered captures at all four ends and require zero IP, tunnels or gateways there. With R withholding, no delivery. With R forwarding, one request each way, two signed DATA replies, four matching network receipts and one delivery per body. A virtual first link leaves the physical test open.
2. Native cold start requires publicly documented trust material, an independently operated registry and a complete audit of dependencies with Relcom unreachable. Start, register, obtain and advance state, discover a peer, resolve a name and exchange data without IP, DNS, NTP or vendor access, including required registry, validator and naming traffic. Two readers must agree through two checkpoint changes, reassignment, expiry, negative and conflicting answers. Distinguish missing names from missing proof. Check stale state, untrusted time, incompatible versions and recovery. Reject unsafe operations without fallback. A local fixture on the cables cannot close this part.

Mapped items · `0.4-1` `0.4-2` `0.4-3` `0.4-4` `0.8-1` `0.8-2` `0.8-3` `0.8-4` `0.8-5` `0.8-6` `M-3`

## 09 · Independent implementation

External team required · editors and independent manufacturer. Supply a versioned whole-node specification, compatibility table, reference inputs, offline build procedure and public operator manual. Mark normative text, translations, archived drafts, optional profiles and deviations. Start with the [91-case kit](external-implementers.md). Record the outside team's answers and digest before revealing expected results.

An external team builds a client and router from the specification without copying project code. Require identical classifications of permitted, refused and unverifiable inputs. Swap roles, rotate credentials and reproduce failures across both implementations. Publish a compatibility matrix, versioned corrective cases, a reproduction report and approved, sanitized evidence. Keep originals under agreed custody. A reader alone does not close whole-node compatibility.

Mapped items · `0.9-1` `0.9-3` `0.9-4` `0.9-5` `0.9-6` `0.9-7` `1.0-3` `1.0-4` `M-1` `M-2` `D4`

## 10 · Joint acceptance · Relcom offline

Open · three independent operators at separate sites and two independent implementations. Publish the exact version, several-dozen-node topology, two disjoint transit paths, operator access, budgets, time limits, controls, failures and verification method before testing. Disable IP throughout the participating stack, including state and names. Replicate failures and rotate keys. Run the entire [acceptance exercise](ipvx-roadmap.md#acceptance-exercise) in one campaign.

Register a fresh node, resolve its peer by name and establish a permitted connection. Transfer exactly 1,000,000,000 bytes. Stop the active relay mid-transfer. Require authorized failover without a new registry write and equal file digests. Revoke the grant, measure finality and each node's first observation and refusal. Require rejection within the published bound and no subsequent reuse. Exchange client and router implementations and repeat from the other origin. Require matching evidence from all operators and an independent reproduction report covering A-1 through A-17 together. Apply A-18 to every report. This demonstrates interoperability under the tested conditions only.

Mapped items · `0.9-1` `0.9-2` `0.9-3` `0.9-4` `0.9-5` `0.9-6` `0.9-7` `1.0-1` `A-1` `A-2` `A-3` `A-4` `A-5` `A-6` `A-7` `A-8` `A-9` `A-10` `A-11` `A-12` `A-13` `A-14` `A-15` `A-16` `A-17` `A-18`

## 11 · IPvX 1.0 · Release decision

Open · owner, maintainers and reviewers. Publish the exact specification and test suite accepted in 10, results, change and extension rules, identifier allocation, security contact, conformance policy, and implementation and redistribution terms covering code, texts, vectors and dependencies. Include instructions for running an independent registry, operating a node and joining a peer. Verify a clean build and operation without Relcom accounts, products or online services.

Record the review and release decision with an immutable version and digests. Release only after all mapped requirements have evidence and the joint run has passed. An unresolved mandatory item keeps the candidate open. Project release, individual Internet-Drafts and IETF standardization are separate decisions. No claim of global scale or speed superiority follows.

Mapped items · `1.0-1` `1.0-2` `1.0-3` `1.0-4` `1.0-5` `M-1` `M-2` `M-3` `M-4` `D1` `D5`
