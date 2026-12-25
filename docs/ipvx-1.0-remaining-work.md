# Remaining work to IPvX 1.0

State of `main` at [16cc56ae](https://github.com/relcom-technologies/ipvx-research/tree/16cc56aef1413da2d3b9986f225febcc0c9010f6), checked on 25 December 2026.
Each exit condition in the [roadmap](ipvx-roadmap.md#milestones-and-exit-tests)
has a row with its evidence, what is missing, who can supply it and what that
waits for. This page authorizes no run, transaction, merge, release or message.

## What decides the date

**No date can be given yet.** The last two stages need people outside the
project: a team that writes its own implementation, and three operators with
their own sites. The project's documents record nobody in either role, and only
they can say how long they need.

Before they can build and connect a complete node, three things must exist:

1. Terms for implementing and redistributing IPvX. The owner decides them.
2. One specification version that covers a whole node. An agent can write it
   once the owner has chosen between the competing formats.
3. A way to check the registry over a link without IP. The lab does this with
   its own test witnesses. For a public chain the drafted format stops at an
   Ethereum version that Sepolia was
   [scheduled to leave on 6 October 2026](https://blog.ethereum.org/2026/09/17/glamsterdam-testnet-announcement).

No stage from 0.3 to 1.0 has passed all its conditions. Stages 0.4 to 0.8 all
have working prototypes and recorded experiments.

## How far the evidence reaches

One operator ran every experiment. The tables name where each result was
obtained, using these levels:

| Level | What exists |
| --- | --- |
| One machine | Most experiments, in containers, namespaces or processes. This includes [NET-001-F](../experiments/bcp02-net-001-f/README.md) on a dedicated VM |
| Several VMs, one operator | The ten [BOOTSTRAP-016](../experiments/bootstrap-016/portability/README.md) scenarios repeated on three separate Linux VMs, and [STREAM-019](../experiments/stream-019/README.md) computed on two. No IPvX packets passed between VMs |
| Several physical hosts, one operator | An earlier lab network of [five VMs on three physical hosts](claims-consistency-2026-10-30.md#architecture-и-live-mesh) with Ethernet frames between nodes and a [detour around a failed relay](../rfc/0002-local-routing.md). It ran its own code, before BCP 0.2, with fixed admission and no Ethereum registry |
| Independent operators | **Nothing yet, for any stage** |

In the tables, **shown** means that the linked file demonstrates the condition
in the project's own lab. **Partly** means that it covers only some of it.
**Missing** means that `main` has no evidence for it. "Agent" is an assistant
working under the owner's account. D1 to D7 are the
[owner's decisions](#decisions-for-the-owner).

| Stage | Conditions | Shown | Partly | Missing |
| --- | ---: | ---: | ---: | ---: |
| 0.3 | 5 | 1 | 1 | 3 |
| 0.4 | 4 | 3 | 1 | 0 |
| 0.5 | 8 | 4 | 3 | 1 |
| 0.6 | 3 | 0 | 3 | 0 |
| 0.7 | 8 | 2 | 3 | 3 |
| 0.8 | 6 | 2 | 4 | 0 |
| 0.9 | 7 | 0 | 3 | 4 |
| 1.0 | 5 | 0 | 2 | 3 |
| Acceptance | 18 | 0 | 10 | 7, and one rule for the report |

## Stage 0.3: live registry state

Another session works on this stage in draft
[PR 117](https://github.com/relcom-technologies/ipvx-research/pull/117), which
builds on five earlier drafts. Nothing in them counts here until it is merged.

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.3-1 | Recheck the contract code of REG-001 run 6 through the pinned light client | Shown | [Four read windows on 20 December](../experiments/bcp02-net-001-l/preflight/diagnostic-20261220.json), one VM | The [protocol](../experiments/bcp02-net-001-l/protocol.json) asks for the check again before the first transaction | Agent | D7 |
| 0.3-2 | Resolve the read-window constraint | Partly | [Replay of both refresh rules](../experiments/bcp02-net-001-l/refresh_replay.json) on the polls of 20 December | `main` still lists the rule as open. The owner's acceptance of rule 0.2 is recorded only in PR 117. Reading three nodes, four edges and two policies has not been timed live | Owner, agent | Merge of the drafts |
| 0.3-3 | Run all F variants with real authorization changes | Missing | [F itself](../experiments/bcp02-net-001-f/result.json) passed 14 of 14 on one VM with synthetic registry state | The program that drives the live run, sending transactions under a separate permit, the light client on the test VM, permission for up to 24 Sepolia transactions ([open list](../experiments/bcp02-net-001-l/README.md#6-что-нужно-до-запуска)) | Agent, owner | Merge of the drafts, D7 |
| 0.3-4 | Verify captures | Missing | Done [for F](../experiments/bcp02-net-001-f/raw/verify.json), one VM | Captures of the live run | Agent | 0.3-3 |
| 0.3-5 | Publish L1 timings for revocation and key rotation | Missing | [REG-001](../experiments/bcp02-reg-001/results.json) measured 14.2 to 19.0 minutes from submission to finality on Sepolia | L1 itself, the time from submission to the first refusal | Agent | 0.3-3 |

## Stage 0.4: names

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.4-1 | Specify canonical names, expiry, negative answers and proof validation | Shown | [NAME-001](../experiments/name-001/README.md), offline | Nothing in this row | — | — |
| 0.4-2 | Specify ownership and updates | Partly | [Issuance rules as a model](../experiments/name-001/model.py), offline | A naming registry that enforces the rules, a writer with checked rights, delivery of the naming root to nodes | Agent; owner for any deployment | D3 |
| 0.4-3 | Two readers resolve the same identity from the same state | Shown | [Python](../experiments/name-001/names.py) and [Go](../experiments/name-001/reader.go) agree on [40 cases](../experiments/name-001/vectors.json), offline | Both readers share authors. A reader by others counts under 0.9-1 | Outside team | D6 |
| 0.4-4 | Test reassignment, stale proofs and conflicting answers without DNS fallback | Shown | [Model tests](../experiments/name-001/test_names.py) offline; on one machine a [conflict](../experiments/content-001/README.md) and a [damaged proof](../experiments/content-003/README.md) stopped the transfer | The same against a real naming registry | Agent | 0.4-2 |

## Stage 0.5: routing

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.5-1 | Two authorized paths, signed announcements | Shown | [ROUTE-003](../experiments/route-003/README.md), 42 nodes on one machine | — | — | — |
| 0.5-2 | Loop rejection | Shown | [ROUTE-001 tests](../experiments/route-001/test_paths.py), offline | — | — | — |
| 0.5-3 | Link loss and recovery | Shown | One machine: [cut links](../experiments/route-003/README.md), a [silent relay](../experiments/route-004/README.md), [restarted routers](../experiments/route-007/README.md), a [lost handshake frame](../experiments/route-008/README.md). Physical hosts: the [earlier lab network](../rfc/0002-local-routing.md), with other code | BCP 0.2 on physical links. No upper bound on recovery: two lost handshake frames [exceeded the declared limit](../experiments/route-008/README.md#limitations-found-while-checking) in a model | Agent; owner for equipment | Equipment |
| 0.5-4 | Measure convergence | Partly | [ROUTE-005](../experiments/route-005/results.md): announcements crossed 42 processes in 29 to 53 ms, one machine | Real distances and steady change | Agent, operators | D6 |
| 0.5-5 | Measure invalid routes, loss and policy enforcement | Partly | [ROUTE-002](../experiments/route-002/README.md), [ROUTE-003](../experiments/route-003/README.md), [ROUTE-005](../experiments/route-005/results.md), one machine | Between separately run networks | Agent, operators | D6 |
| 0.5-6 | Limits of path length | Shown | [2 to 8 nodes](../experiments/route-003/evidence/bounds.json), one machine | — | — | — |
| 0.5-7 | Limits of aggregation | Missing | [ROUTE-003](../experiments/route-003/README.md) records that there was none | A rule for aggregating routes, then a test | Agent | — |
| 0.5-8 | State per router across domains | Partly | [ROUTE-003](../experiments/route-003/README.md) counts sessions and routes per node in three logical regions under one administration | Growth with the number of separately run domains | Agent, operators | 0.5-7 |

## Stage 0.6: compact data path

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.6-1 | Compare setup cost and useful bytes against 0.2 at each hop count | Partly | [COMPACT-001](../experiments/compact-001/README.md) computes one to seven hops. [COMPACT-002](../experiments/compact-002/README.md) measured two hops on one machine | Link measurements at the other hop counts | Agent | — |
| 0.6-2 | Test session identifiers bound to peer, path, key epoch and policy, with expiry, revocation, replay and restart | Partly | [Offline tests](../experiments/compact-001/test_compact.py); lost context on links in [COMPACT-002](../experiments/compact-002/README.md) | Restart and key change on a link in compact mode | Agent | — |
| 0.6-3 | Publish throughput, CPU and latency under equal loads | Partly | [COMPACT-002](../experiments/compact-002/README.md), each combination once, one machine | Repeated, alternating runs with a controlled host load. One 38.196 s run is still unexplained | Agent | — |

## Stage 0.7: streams

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.7-1 | Specify the application API | Missing | [STREAM-001](../experiments/stream-001/README.md) offers a test interface only | An interface for ordinary programs, for streams and datagrams | Agent | D2 |
| 0.7-2 | Specify sequencing and loss recovery | Partly | [STREAM-001](../experiments/stream-001/README.md) and the [transport draft](../rfc/draft-shkittin-ipvx-transport-01.html) | The bulk formats behind the billion-byte transfers appear only in experiment notes | Agent | D2 |
| 0.7-3 | Specify flow and congestion control | Missing | [STREAM-019](../experiments/stream-019/README.md) names both as absent; windows are fixed | Both | Agent | — |
| 0.7-4 | Specify MTU handling and limits | Partly | Fixed 1,500-byte MTU, [payload per path length](../experiments/route-003/evidence/bounds.json), streams up to 1,000,000,000 bytes | Other MTUs, longer streams | Agent | D2 |
| 0.7-5 | Exercise reordering and duplication | Partly | Both offline in [STREAM-001](../experiments/stream-001/README.md); duplicates on links in [STREAM-020](../experiments/stream-020/README.md), one machine | Reordering on links | Agent | — |
| 0.7-6 | Exercise congestion | Missing | — | Several flows over one narrow link | Agent | 0.7-3 |
| 0.7-7 | Exercise interruption and resumption | Shown | [STREAM-022](../experiments/stream-022/README.md) killed a whole relay; [STACK-003](../experiments/stack-003/README.md) restarted the endpoints. One machine | A physical outage | Agent; owner for equipment | Equipment |
| 0.7-8 | Verify end-to-end contents | Shown | [STREAM-022](../experiments/stream-022/evidence/observed.json): equal digests for 1,000,000,000 bytes in both directions, one machine | — | — | — |

## Stage 0.8: operation without IP

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.8-1 | Cold boot from documented public trust material | Partly | One machine, from test witnesses: [BOOTSTRAP-002](../experiments/bootstrap-002/README.md), [BOOTSTRAP-003](../experiments/bootstrap-003/README.md), [BOOTSTRAP-007](../experiments/bootstrap-007/README.md) | The same from the registry chosen for 1.0. The [bootstrap draft](../rfc/draft-shkittin-ipvx-bootstrap-03.html) has [vectors](../rfc/draft-shkittin-ipvx-bootstrap-00-vectors.json) but no reader in this repository | Agent | D3 |
| 0.8-2 | Obtain and advance verified state over native links | Partly | [STACK-009](../experiments/stack-009/README.md) and [STACK-011](../experiments/stack-011/README.md) on one machine. [BOOTSTRAP-016](../experiments/bootstrap-016/portability/README.md) repeated on several VMs, without traffic between them | The same from the registry chosen for 1.0 | Agent | D3 |
| 0.8-3 | Discover peers, resolve names and deliver data | Shown | [CONTENT-003](../experiments/content-003/README.md), one machine, test registry | — | — | — |
| 0.8-4 | Audit all links | Partly | [STACK-013](../experiments/stack-013/README.md) compares captures with interface counters, one machine | Physical interfaces, watched by someone other than the operator under test | Agent, operators | D6 |
| 0.8-5 | Fail closed on stale or conflicting state | Shown | [BOOTSTRAP-013](../experiments/bootstrap-013/README.md), [STACK-012](../experiments/stack-012/README.md), one machine | A relay still forwards until it learns of a withdrawal: [BOOTSTRAP-010](../experiments/bootstrap-010/README.md) counted eight such packets | Agent | — |
| 0.8-6 | No hidden IP gateway, DNS, NTP or online vendor service | Partly | Containers without a network in [BOOTSTRAP-002](../experiments/bootstrap-002/README.md); [three guest systems without IP](../data/strict-native-2026-10-27/summary.json), with other code | A trusted time source: these BCP runs used a set clock. A physical device | Agent; owner for equipment | Equipment |

## Stage 0.9: interoperability

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 0.9-1 | Two independently authored implementations | Missing | Python, Go, [Node.js](../experiments/interop-006/README.md) and [C](../experiments/interop-007/README.md) programs all come from this project | An implementation by another team | Outside team | D1, D6 |
| 0.9-2 | Three independently administered networks | Missing | — | Three operators | Operators | D6 |
| 0.9-3 | Exchange roles | Missing | The project's own Go and Python endpoints [exchanged roles](../experiments/stream-003/README.md) | The same between two independent implementations | Outside team, agent | 0.9-1 |
| 0.9-4 | Rotate credentials | Partly | [Key changes on Sepolia](../experiments/bcp02-reg-001/README.md); a [relay key](../experiments/bootstrap-016/README.md) on several VMs; [all four witnesses](../experiments/stack-011/README.md) on one machine | The same across operators | Operators, agent | 0.9-2 |
| 0.9-5 | Reproduce failures | Partly | Failed runs are kept, for example in [STREAM-019](../experiments/stream-019/README.md) | A reproduction by someone else | Outside team, operators | 0.9-1, 0.9-2 |
| 0.9-6 | Publish a compatibility matrix and deviations | Missing | — | The format can be written now, the contents need outside results | Agent, outside team | 0.9-1 |
| 0.9-7 | Publish raw evidence with secrets removed | Partly | Published per experiment, for example [STREAM-022](../experiments/stream-022/evidence/observed.json) | Evidence of the joint runs | All | 0.9-3 |

## Stage 1.0: release

| Row | Condition | State | Evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| 1.0-1 | Pass the acceptance exercise | Missing | See the next table | — | All | Rows A-1 to A-17 |
| 1.0-2 | Resolve implementation rights | Missing | The [rights statement](../README.md#content-and-dependency-rights) calls them an open question | A decision | Owner | D1 |
| 1.0-3 | Publish the complete versioned specification | Partly | [BCP 0.2](proposals/bcp-0.2/README.md) and [twelve individual Internet-Drafts](../rfcs.html#internet-draft) | One version that covers a whole node, see [what the documents leave open](external-implementers.md#what-the-documents-leave-open) | Agent | D2, D3, D4 |
| 1.0-4 | Publish the test suite and results | Partly | [Exercises](external-implementers.md#the-exercises) with separate reviewer archives | Tests for the missing parts and outside results | Agent, outside team | 1.0-3 |
| 1.0-5 | Record the decision under the project's review process | Missing | [RFC-0003](../rfc/0003-participation-and-voting.md) is a draft with a 72-hour voting window; [one person](../governance.json) can vote today | The decision. Whether one voter is enough for an open standard is the owner's question | Owner | 1.0-1 |

## Acceptance exercise

Conditions of the [acceptance exercise](ipvx-roadmap.md#acceptance-exercise).
A lab result helps to prepare it and closes no row, because every row must hold
in the joint run.

| Row | Condition | State | Closest evidence and where | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| A-1 | Three independent operators at separate sites | Missing | — | The operators, their sites and the links between them | Operators | D6 |
| A-2 | Several dozen nodes | Partly | [42 nodes](../experiments/stream-022/README.md), one machine | The same number spread over the sites | Operators | A-1 |
| A-3 | Two disjoint transit paths | Partly | [Two paths sharing only the endpoints](../experiments/route-003/README.md), one machine | Separate equipment for each path | Operators | A-1 |
| A-4 | An external team implements from the specification and public vectors without copying the reference | Missing | — | The team, and a specification that suffices | Outside team | D1, D6, 1.0-3 |
| A-5 | Exchange a client and a router between implementations | Missing | [Own Go and Python programs](../experiments/stack-005/README.md), one machine | The other implementation | Outside team, agent | A-4 |
| A-6 | Start with IPv4 and IPv6 disabled, including the registry and naming path | Partly | [BOOTSTRAP-002](../experiments/bootstrap-002/README.md), one machine, test registry | The chosen registry reachable without IP. The live client of stage 0.3 uses HTTPS | Agent, operators | 0.8-1, 0.8-2 |
| A-7 | Register a new node | Partly | [REG-001](../experiments/bcp02-reg-001/README.md) on Sepolia, over IP | Registration as part of the joint run | Operators | D3 |
| A-8 | Resolve its peer by name | Partly | [CONTENT-003](../experiments/content-003/README.md), one machine | A name in the chosen registry | Agent, operators | 0.4-2 |
| A-9 | Establish a permitted connection | Partly | [NET-001-F](../experiments/bcp02-net-001-f/README.md), one VM | The same across sites | Operators | A-1 |
| A-10 | Transfer 1,000,000,000 bytes | Partly | [STREAM-022](../experiments/stream-022/README.md), one machine | The same across sites | Operators, outside team | A-4, A-9 |
| A-11 | Stop the active relay mid-transfer, fail over without a new chain write, finish with equal digests | Partly | [STREAM-022](../experiments/stream-022/README.md): four such transfers finished, one machine | A stopped device instead of a killed process | Operators | A-10 |
| A-12 | Revoke the connection, record the time from submission to the first refusal, finality and each node's first observation | Missing | Finality alone in [REG-001](../experiments/bcp02-reg-001/results.json) | The full measurement. Stage 0.3 tries it first on one VM | Agent, operators | 0.3-5, D3 |
| A-13 | Reject further traffic within the predeclared bound | Missing | The [interoperability draft](../rfc/draft-shkittin-ipvx-interoperability-00.html) defines two bounds without values | The values, chosen before the run | Agent, operators | 0.3-5 |
| A-14 | Repeat with the other implementation originating | Missing | — | The second run | Outside team, operators | A-11, A-12 |
| A-15 | Publish topology, resource limits, timing bounds, controls, expected failures and verification method before running | Missing | The [NET-001-L protocol](../experiments/bcp02-net-001-l/protocol.json) shows the form | The plan for the joint run | Agent, all parties agree | A-1, A-4 |
| A-16 | Retain source revisions, public configuration, captures and an independent reproduction report | Partly | The project keeps its own, for example in [STREAM-022](../experiments/stream-022/README.md) | A report by someone who did not run the test | Operators, outside team | A-14 |
| A-17 | Distinguish a verified native link from an IP-based underlay | Partly | The [Ethernet draft](../rfc/draft-shkittin-ipvx-ethernet-01.html) sets the check | Proof of what carries each link between the sites | Operators | A-1 |
| A-18 | Make no claim of global scale or better performance | Rule for the report | — | — | All | — |

## What a manufacturer must receive

The four items of the [roadmap list](ipvx-roadmap.md#what-a-manufacturer-must-receive).

| Row | Item | State | Evidence | Missing | Who | Waits for |
| --- | --- | --- | --- | --- | --- | --- |
| M-1 | Versioned specification | Partly | See 1.0-3 | See 1.0-3 | Agent | D2, D3, D4 |
| M-2 | Offline vectors and a reproducible procedure | Partly | [Exercises and their build check](external-implementers.md#the-exercises) | Vectors for the parts without a specification | Agent | 1.0-3 |
| M-3 | Public procedures to start an own registry and join a peer | Partly | [Operator exercise](../experiments/bootstrap-007/README.md#three-offline-kits), offline with test keys | Joining a peer run by someone else, with all Relcom services unreachable | Agent, operators | D3, D6 |
| M-4 | Terms, change process, identifiers, security contact, conformance policy | Missing | The [rights statement](../README.md#content-and-dependency-rights) leaves licensing open | All of them | Owner | D1, D5 |

## Order of work

**The chain that sets the date:** the owner's decisions D1 to D4, then one
specification, then the outside implementation, then the joint run, then the
release decision. The operators can prepare while the implementation is being
written. Everything else fits beside this chain.

Agent times are working time to a result of the kind already in the
repository. They leave out the owner's review, merges and waiting for others.

| Work | Closes | Can start | Agent time and its basis |
| --- | --- | --- | --- |
| Live registry run | 0.3 | Now, in draft PR 117 | 2 to 4 hours for the missing driver. The earlier parts took [2 h 11 min](https://github.com/relcom-technologies/ipvx-research/pull/102) and [1 h 52 min](https://github.com/relcom-technologies/ipvx-research/pull/117) between first and last commit. The [protocol](../experiments/bcp02-net-001-l/protocol.json) caps the run itself at 2 hours |
| First offline exercises by an outside team | Prepares 0.9-1 | After D6; a team may also want D1 | No agent work |
| Naming registry | 0.4-2, 0.4-4 | Rules now, the binding after D3 | 1 day. REG-001 went from proposal to live result in [21 hours](https://github.com/relcom-technologies/ipvx-research/pull/61) with its contracts already written |
| Route aggregation, compact path, congestion, API | 0.5-7, 0.6, 0.7 | Now, side by side | Hours per lab experiment. Of 65 experiments started on 18 to 20 December, half took under 24 minutes from first to last commit and a quarter over 2.5 hours. This gives no basis for tuning congestion control on real links |
| One specification version | 1.0-3 | After D2, D3 and D4 | 1 to 2 days. The twelve drafts went from [first](https://github.com/relcom-technologies/ipvx-research/pull/106) to [latest edition](https://github.com/relcom-technologies/ipvx-research/pull/114) in 32 hours |
| Registry proof without IP | 0.8-1, 0.8-2, A-6 | After D3 | No estimate for a public chain, nothing comparable has been done here. Hours if the witness design is kept |
| Exercises for a whole node | 1.0-4 | After the specification | Hours, as for the lab experiments above |
| Tests on physical devices | 0.5-3, 0.7-7, 0.8-6 | When the owner supplies equipment | No estimate, not done with BCP 0.2 |
| Outside implementation | 0.9-1, A-4 | After D1, D6 and the specification | The team's own time |
| Three operators and their links | 0.9-2, A-1 | After D6 | The operators' own time |
| Plan for the joint run, matrix format | A-13, A-15, 0.9-6 | Draft now, final with the parties | Hours, on the same basis |
| Joint run | 0.9, A-1 to A-17 | After all of the above | Depends on every party |

## Decisions for the owner

In order of their effect on the date.

| Decision | Why it matters |
| --- | --- |
| **D1. Terms for implementing, redistributing and contributing** | A manufacturer may refuse to write code before they are known. Release needs them in any case |
| **D2. Transfer formats of 1.0** | The drafts describe one small-chunk format. The large transfers used others. The compact path is in no draft |
| **D3. Registry for 1.0 and its proof without IP** | A public chain needs a new proof format. The witness design already works without IP in the lab, but trust then rests on whoever holds the witness keys. The roadmap calls Sepolia a test binding |
| **D4. The normative text and its language** | The [BCP 0.2 profile](proposals/bcp-0.2/README.md) is normative in Russian only, and the English drafts differ from it in places |
| **D5. Security contact, conformance policy, process for changes and identifiers** | The roadmap requires all of them for manufacturers. None exists |
| **D6. Whether to send the two invitations, and to whom** | Drafts for the [implementation team](outreach/draft-implementation-team.md) and the [operators](outreach/draft-operators.md) are ready and unsent |
| **D7. The live registry run** | Merging the drafts in order, the test VM and up to 24 Sepolia transactions |

Two smaller points need attention. BCP 0.2 promised a [review of Sepolia
support](proposals/bcp-0.2/README.md) by 1 December 2026, and neither the docs
nor the history record one. The [adapter for a fully validated node](../adapters/bcp02/README.md)
refuses the new Ethereum block format; only the light-client path of stage 0.3
has read Sepolia since the scheduled change.

## Research criteria

The [21 review items](ipvx-roadmap.md#research-criteria-from-the-twelve-individual-internet-drafts)
refine rows above.

| Items | Subject | Rows |
| --- | --- | --- |
| 1, 4 | Ethereum version, profile and first HELLO | 0.8-1, 0.8-2 |
| 2 | First neighbour and full path | 0.8-3, A-9 |
| 3, 10 | Route order, alternate path on retry | 0.5-1, 0.5-3, A-11 |
| 5, 14 | Refresh and trusted time | 0.3-2, 0.8-6, A-12 |
| 6, 16, 17 | Checks before the first packet | 1.0-3, A-9 |
| 7, 20 | Record owner and node operator | 0.9-4, A-7 |
| 8, 13, 15 | Recovery and age of the first trust input | 0.8-1, 0.8-5 |
| 9 | Transfer profiles, one billion bytes | 0.7-2, A-10 |
| 11, 12 | Framing, origin of artifacts | 1.0-3, 1.0-4 |
| 18, 19, 21 | Outcomes and wording of evidence | 0.9-6, 0.9-7, A-16 |
