# Road to IPvX 1.0

**Any manufacturer must be able to implement IPvX in an operating system,
router or device, independently of Relcom.** A conforming network must be able
to start, admit peers, resolve names, forward traffic and recover after failure
with Relcom offline. This is the release criterion.

Work plan recorded 2026-12-18. Milestone labels below are planning targets.
They do not assign wire versions, adopt an RFC, grant a licence, authorize a
run or claim a release. [BCP 0.2](proposals/bcp-0.2/README.md) remains the
experimental wire profile. Preserve its vectors and results.

## Baseline

[REG-001](../experiments/bcp02-reg-001/README.md) measured Sepolia registry
changes. [REG-001-LC](../experiments/bcp02-reg-001-lc/README.md) checked current
state using a light client. [NET-001-F](../experiments/bcp02-net-001-f/README.md)
passed 14 variants on one Linux VM with synthetic state. The earlier mesh used
pre-admitted peers. None demonstrates live registry-controlled delivery across
independent operators. Keep these evidence sets separate.

On 2026-12-18 a [read-only preflight](../experiments/bcp02-net-001-l/preflight/result.json)
verified the three run 6 contract runtimes and immutable links in three
windows. The fourth required read stopped with `STATE_UNAVAILABLE`. The
refresh rule remains open. NET-001-L has no live delivery result.
The [local N08 rehearsal](../experiments/bcp02-net-001-l/n08/README.md)
tested Linux filtering and recovery with a synthetic registry. A cached
reply despite the block is an inconclusive outcome.

In the [local state delivery check](../experiments/bcp02-net-001-l/README.md#односторонняя-передача-состояния),
three separate node processes committed the next registry checkpoint in the
control run. When one node exited during setup for the next update, the
writer stopped on its closed pipe. After writer exit, all six surviving
nodes across three trials refused state, including three that had already
received the new record. Concurrent reads before writer exit, the VM and
live finalized state remain untested by these trials.

[STACK-001](../experiments/stack-001/README.md) connects the offline
experiments in four local processes. Two 1,000,000-byte transfers with
fresh handshakes, encrypted requests and receipts survived a relay exit.
These results use simulated links, test witnesses and one operator. They
do not meet the external acceptance exercise below.

The [disk-backed variant](../experiments/stack-001/README.md#disk-backed-variant)
used SQLite and file storage in the same four-process test. Both 1 MB
transfers preserved 7,813 unique delivery records and completed receipts
after a relay exit.

[STACK-003](../experiments/stack-003/README.md) recovered file and journal
progress after abrupt sender or receiver exit across 20 local runs. Both
1 MB transfers restarted from a 500,096-byte prefix and completed on the
alternate path. These tests require the same authenticated checkpoint and
a surviving supervisor. Host loss and full storage rollback remain open.

[STACK-002](../experiments/stack-002/README.md) repeated both directions
over four isolated Linux veth pairs. The recorded 1 MB transfers each
used 31,275 full frames. An offline verifier checks witness statements,
name proofs, signatures, retry identity and per-interface accounting.
All four actors shared one host and one administrator.

[BOOTSTRAP-002](../experiments/bootstrap-002/README.md) added four dedicated
Ethernet pairs. The devices exchanged public keys and obtained signed test
state and name proofs before sending data. Python and Go verified both
15-frame startup and withdrawal records. Each run also moved 8,193 bytes
over the four data links. Device authorization, time and the test witness
set still came from one supervisor. Independent boot and finality remain open.

[BOOTSTRAP-003](../experiments/bootstrap-003/README.md) moves network and
registry selection to a local 312-byte file. Two offline readers accepted
the six corresponding synthetic histories and rejected all twelve
cross-network substitutions. Both also verified a fresh fourth deployment
without changing code. The same lab generated all keys. Provisioning real
devices, migrating roots and independently controlled witnesses remain open.

[STACK-010](../experiments/stack-010/README.md) used locally provisioned
roots through enrollment, name verification, routing and withdrawal.
With the same four device keys but different founding witnesses, eight
signed HELLOs produced eight profile refusals and no response frames.
With matching local settings six isolated Ethernet transfers completed,
including 1 MB in both directions. The original controller still selected
all trust groups. Cross-operator policy remains untested.

[BOOTSTRAP-004](../experiments/bootstrap-004/README.md) exercises one
planned replacement of all four witness keys while preserving the original
network identity. The two offline readers matched 50 open examples and
the four ports of a fresh deployment. A local Python journal stopped use
of the old head at the scheduled time, even without the new certificate.
This assumes trusted time, local policy and storage. It does not cover
emergency recovery, repeated rotation or a live transition between owners.

[STACK-011](../experiments/stack-011/README.md) switched witness groups
during six transfers over isolated Ethernet links, including 1 MB in
both directions. The three surviving devices refused all nine retiring-key
controls per trial. After a scheduled delay at the backup relay, the
sender reported a usable new route 1.210 to 1.231 seconds after the switch
time. The sender had already recovered all outstanding requests and was
paused. Handover under load and independent operators remain open.

[Follow-up tests](../experiments/stack-011/README.md#follow-up-conflict-tests)
found that a second signed target could be ignored. The revised lab actors
stop on two authenticated targets even after installation. These checks
are separate from the captured transfers. In [INTEROP-004](../experiments/interop-004/README.md)
two local readers agreed on 232 steps across 40 port histories, including
92 requested restarts. Python reopened SQLite. Go simulated restart from
serialized state. The Go Ethernet actor itself has no persistent journal.

[INTEROP-006](../experiments/interop-006/README.md) tested whether a new
port reader could be written from the distributed documents. The JavaScript
reader matched the 40 histories and 88 more before a boundary test exposed
an unspecified zero timestamp. It accepted two histories the other readers
rejected. With the timestamp rule explicit and applied, all three matched
364 decisions on 96 supplemental histories. They remain under one operator.
No independent implementation or release credit follows from these runs.

[BOOTSTRAP-005](../experiments/bootstrap-005/README.md) repeated the 40
histories with actual process replacement on local disk. Each reader
matched all 232 decisions across 92 forced restarts. A signed conflict
committed before exit blocked use on reopen. An exit before commit could
leave the preceding identity available. Reacquiring unacknowledged
updates, power-loss behaviour and recovery of live ports remain open.

[BOOTSTRAP-006](../experiments/bootstrap-006/README.md) placed a durable
local queue in front of both port readers. In 32 receiver interruptions
per reader, the application obtained no identity while acknowledgements
were missing. Repeated delivery of a conflict blocked the port even
after a further restart. Two extra source exits per reader recovered
the same way. All application queries must pass through the trusted
source. Direct access to an out-of-date receiver can expose old state.
The [additional controls](../experiments/bootstrap-006/README.md#follow-up-controls)
require a fresh channel after timeout and preserve time during a backlog.
Restoring only the source to a snapshot taken before an unsent conflict
can still erase that conflict. An independent record is needed to detect it.

[STACK-012](../experiments/stack-012/README.md) held the source lock
through admission and emission on one Python relay with an in-memory
Ethernet sink. With each port reader, five fresh packets reached the
destination and five distinct queued outputs were discarded. No bytes
escaped during the refusals. A [separate deadline test](../experiments/stack-012/README.md#additional-checks-defined-after-the-seven-trials)
first found that the relay could write an expired packet while the port
was current. The corrected gate rechecks DATA and session lifetimes
before emission.

[STACK-013](../experiments/stack-013/README.md) repeated the relay
checks over Linux virtual Ethernet. Per port language, 22 DATA frames
reached the relay, 12 entered BCP processing and six reached the
destination. Two capture sets of 100 frames each agreed with Linux
counters and offline replay. These trials share a relay implementation,
operator and synthetic clock. Physical interfaces, setup through the
gate and revocations beyond the second checkpoint remain open.

[CONTENT-001](../experiments/content-001/README.md) requested a static
page by the local name `one.lab` over two private Ethernet links. Both
port workers allowed 38 chunks and 38 receipts for a 4,788-byte document.
After a conflict between chunks the receiver produced no file. An offline
browser rendered both complete files identically to the original at
two viewport sizes. Name resolution ran in the IPvX client.

[CONTENT-002](../experiments/content-002/README.md) started an exchange
from each permitted browser navigation via a dedicated loopback listener.
Two fresh Chrome profiles visited an experiment-only alias. Across both
profiles, four pages rendered, two conflicts replaced the prior page and
four requests for unsupported names or paths stayed local. Both browser
logs reported zero DNS transaction events. The HTTP leg used loopback IP,
the IPvX leg used isolated Ethernet and the registry was preloaded.
The [implementation exercise](../experiments/content-002/port.md)
describes the boundary without requiring a particular browser or provider.
Browser-native origins, independent clients and live cold start without
DNS remain open.

[CONTENT-003](../experiments/content-003/README.md) repeated navigation
with empty participant storage. A separate local issuer sent the signed
state over private Ethernet using operator-selected trust inputs.
All 22 enrollment challenges were distinct. Four documents arrived, two
transfers stopped on conflict and two bad name proofs stopped activation
before the first data-link frame. Two temporary browser profiles recorded
no DNS transaction events. This checks an isolated bootstrap from public
test material. The next steps include a current registry, an independent
issuer and trustworthy time without a vendor connection.

[INTEROP-005](../experiments/interop-005/README.md) supplies 24 receiver
histories across 68 process sessions. Both local readers matched all
256 commands, including 16 interruptions. A retry of a committed decision
can return its receipt even when a fresh identity query must fail.
Local comparison does not establish independent implementation.

[INTEROP-002](../experiments/interop-002/README.md) adds 48 public cold-start
cases including correctly signed inconsistent state. A manufacturer can
submit answers using only the published formats and inputs. Keep the score
separate from the 91 BCP and naming cases. Both local readers share authorship.

The [Go receiver](../experiments/interop-001/goreceiver/README.md)
also reproduced all 51 BCP and 40 naming decisions from the public input
with no external modules. It consumes synthetic state one trial at a time.
The same contributor developed the Python and Go implementations.
In [12 mixed-language exchanges](../experiments/interop-001/goreceiver/README.md#measured-exchange),
the endpoints switched languages and each language served as the relay.
All requests (1, 128 or 568 bytes) returned an encrypted completion receipt
with the expected digest. Both readers replayed all 48 frames. The test
used process pipes, public test keys and pre-established sessions.
The [Linux builds](../experiments/interop-001/goreceiver/README.md#linux-portability)
returned identical 91-case answers on arm64 and on emulated amd64 and
riscv64. Physical device tests remain open.

[STACK-005](../experiments/stack-005/README.md) replaced the prepared
sessions with fresh enrollment, name checks and authenticated sessions
over eight virtual Ethernet links. Go and Python each originated a
1,000,000-byte transfer with relay loss, one duplicate and a withdrawal.
Both programs replayed the recorded exchanges. One initial large capture
failed timestamp ordering. Both large transfers passed on repeat with
a shared monotonic capture clock. The controller still coordinates
failover and simulates protocol time. The 1 GB acceptance exercise is open.

[STACK-004](../experiments/stack-004/README.md) closed the command pipes
after activation. In eight isolated Ethernet trials the endpoints used
local carrier or the receipt timeout to recover via S in 1.006–1.019 s,
before any new registry statement. Four transfers renewed sessions and
routes on an unchanged registry at a new signed height and completed.
Four stopped after 128 bytes on withdrawal. The single test issuer, short
transfer and deliberately drained window limit these observations.

[STACK-006](../experiments/stack-006/README.md) combined both languages
with local monotonic clocks and closed command pipes after activation.
In four 1,000,000-byte transfers, R exited at chunk 3,907. The next
authenticated receipt arrived through S in 0.999–1.013 s, before a new
signed checkpoint. Fourteen route renewal rounds per transfer kept the
paths usable beyond the five-second local lease. All four completed and
stopped forwarding after withdrawal. The issuer, kernel and administrator
were shared, with a drained window at the planned interruption.

[STACK-007](../experiments/stack-007/README.md) kept eight requests in
flight at failure. R suppressed four receipts and four DATA packets.
Across four 1,000,000-byte transfers, S returned all eight receipts
within 0.978–1.045 s of R's last decision. Each receiver reported four
duplicates and accepted the four missing chunks. All four signed results
matched the original manifests. The short matrix included eight early
withdrawals at 5,120 bytes. These local runs still used one test issuer,
one operator and a scripted outage.

[COMPACT-001 accounting](../experiments/compact-001/README.md#accounting-on-stack-007-captures)
reconstructed 128,480 records from the same full captures in Python and
Go. For each 1 MB transfer the two-hop estimate fell from 35,291,658 to
16,538,058 bytes including receipts and context setup. Negotiation,
recovery of lost contexts and compact link performance remain open.

[COMPACT-002](../experiments/compact-002/README.md) then sent 252,652
compact records over the private Ethernet links. Four matched 1 MB
comparisons measured 16,554,258 versus 35,291,658 bytes. Median elapsed
time increased from 17.239 to 19.781 s. The slowest compact run took
38.196 s. In twelve trials an intentionally missing DATA or receipt
context was restored by a full retry in 1.003–1.026 s. Support was
preconfigured and the sender bounded the loss to one request.
[INTEROP-003](../experiments/interop-003/README.md) publishes 96
additional offline link cases with independent scoring. Automated
negotiation on a live link and testing by external implementers remain open.

[COMPACT-003](../experiments/compact-003/README.md) tried a signed
readiness record per context. All 512 in-memory cases completed,
including partial support and lost responses. A full input kept later
hops full. In 448 cases no compact frame was sent. After counting the
unframed control records the aggregate saving was 0.33% for this
385-byte workload. The extension still needs an isolated transport,
external implementations and measurements over real links.

[COMPACT-004](../experiments/compact-004/README.md) isolated signed
readiness from the original BCP socket on the same virtual Ethernet
link. All 32 combinations of actor support and direction completed.
Four trials with ignored or altered responses stayed full. The
first large attempt stopped on an unmatched receipt. Four subsequent
1 MB transfers completed, including failover in both directions
between baseline and upgraded relays. Link bytes fell about 53% with
all nodes upgraded and about 26.5% with one baseline relay. Both
program versions came from this lab. A subsequent controlled test
reproduced one way a late completion can become unmatched. The Go
lab sender now checks completed requests without crediting them twice.
The cause of the original failure remains open.

[STACK-008](../experiments/stack-008/README.md) held a receipt across
a real timeout on isolated full-frame Ethernet. Two short exchanges
completed. A 1 MB attempt stopped before its first planned route
renewal, after 476 distinct messages. The repeat renewed every 256
chunks and finished with 30 renewal rounds. The sender counted one
duplicate receipt separately and recovered eight outstanding requests
through S in 0.959336 s. The interrupted capture is preserved.

[STACK-009](../experiments/stack-009/README.md) replaced the chunk
threshold with a 1,500 ms timer in both senders. Four short and two
1 MB transfers completed. All twelve pauses between outgoing data
frames exceeded the five-second local route lifetime. Each contained
at least three verified route exchanges. Eight outstanding requests
recovered over S in 1.004–1.044 s. Both local implementations matched
[12 timer examples](../experiments/stack-009/timer-cases.json) with
49 controlled steps. A missing renewal response can
still stop this experiment. Loss during renewal, physical deployment
and interoperability across independent implementations remain open.

[ROUTE-002](../experiments/route-002/README.md) held eight outstanding
requests across a registry update in six isolated trials. In each
direction, reannouncing the routes delivered 8,193 bytes. Local cache
expiry stopped delivery at 4,608 bytes. Connection withdrawal stopped
it at 3,584 bytes and the relay refused all eight queued packets.
The issuer controlled when the update arrived. Network-wide revocation
delay remains unmeasured.

[ROUTE-003](../experiments/route-003/README.md) used 42 logical nodes on
52 virtual Ethernet links. Both directions learned twelve seven-hop paths.
After a controlled cut at both ends of the preferred group, each sender
received the backup receipt within 7.5 ms of carrier confirmation. Six
successive changes of synthetic transit rights removed all remaining
paths. A separate control under the original permissions could still
select a path. All actors shared a host, one event loop and an operator.
No independent domains, route aggregation or wide-area timing were tested.

[ROUTE-004](../experiments/route-004/README.md) kept all 52 links up and
stopped a separate transit process. Both directions recovered a lost
request and a lost receipt. The cheapest path was still admissible at
timeout. A retry excluding every previous transit node succeeded in all
four cases. Confirmation took 1.029 to 1.033 seconds from dispatch,
including the one-second wait. Each trial recorded three distinct
deliveries. No rights or advertisements changed. The driver controlled
the other 41 nodes in one process. General asynchronous traffic, prolonged
failure and independent operators remain open.

The [STREAM-001 file exercise](../experiments/stream-001/README.md#disk-endpoints-and-one-billion-byte-exercise)
verified the entire 1,000,000,000-byte application object on disk with two
retries and peak process RSS below 24 MB.

[STREAM-002](../experiments/stream-002/README.md) transferred that object
once each way over two seven-hop paths on a single Linux host. BCP opened
both paths and renewed route permissions. Fourteen separate processes
used experimental encrypted Ethernet frames. Killing relay 7 at byte
499998720 left all 52 links up. The retry on the disjoint path took
1.005 and 1.007 seconds from the first attempt through confirmation.
Transfers took 31.113 and 29.661 seconds including recovery. Both
reopened files matched the sender. The short trials retain every frame.
Large trials retain all control frames, selected bulk batches and
per-link counts and digests. The driver controlled the test identities
and provisioned the workers on one host. Independent operators, exchange
of implementations, competing traffic and live revocation remain open.

[STREAM-003](../experiments/stream-003/README.md) paired the Go endpoint
with a Python endpoint written from the public bulk framing instructions
and a process interface. Ten 40,961-byte transfers covered interruptions
after one, four or seven chunks and loss of intermediate or final ACKs
in both directions. The 1 GB transfer to Python resumed after seven
chunks of the middle batch. The reverse transfer lost the final ACK.
The Go receiver compared the last 2,560 bytes before answering again
under a renewed alternate grant. Verified recovery took 1.005 and
5.005 seconds respectively, including the prescribed waits. Both files
matched the source after reopening. One team wrote the endpoints.
The driver, relays, registry fixture and host remained common.

[STREAM-004](../experiments/stream-004/README.md) held a DATA batch
or ACK during a signed change of rights. On one Linux host all 14
workers installed the new state within 25.988 ms of local synthetic
issuance. In all 16 withdrawals the relay refused the queue within
41.363 ms and the sender refused both paths. All eight unchanged
controls completed. When the pending ACK was refused, the receiver
had 30,720 bytes while the sender had confirmation for 20,480.
The scheduler ordered installation before release. Missing notices,
racing traffic, independent registry reads and time to finality
remain unmeasured by this experiment.

[STREAM-005](../experiments/stream-005/README.md) tested 48 transfers
with an omitted policy update. The return copy arrived in 24 cases.
Eight transfers completed and 16 queues stopped on a signed withdrawal.
With both copies missing, all 24 queues expired after 250.105–255.233 ms,
including eight transfers still entitled to proceed. One earlier setup
exceeded its refresh budget. The stopped record and audit correction
are retained. The test required a new decision for one selected queue.

[CONTENT-004](../experiments/content-004/README.md) replayed signed
decisions in a separate local browser fixture. Cancelling a response
left an open article visible and allowed two cache reads after withdrawal.
Closing a dedicated context removed its three tabs and both subsequent
visits received 403 for each withdrawal. Native integration, first-frame
visibility, persisted history, downloads and mobile restore remain open.

[INTEROP-007](../experiments/interop-007/README.md) replaced bulk
forwarding at two routers, one on each path, using C99 written from
the input kit and a relay interface. The first core matched both sets
of 198 histories and 2,602 observable forwards in ten earlier short
captures. All ten new short transfers and both 1,000,000,000-byte
transfers finished after injected relay loss. The long cases recovered
in 1.004935 and 5.008242 seconds, including the deliberate waits.
Only boundary samples survive for the long transfers. One team still
controls both implementations, the Python adapters and the BCP authority.

[ROUTE-005](../experiments/route-005/results.md) ran 42 separate BCP
processes with fresh keys on 52 links. After startup, each worker
managed its own neighbour sessions, advertisements and route cache.
With one branch missing refreshes both endpoints used the other branch.
With both stale they sent no DATA. Fresh announcements restored the
primary. Python and Go replayed all 1,799 frames and signed observations
from three runs. One operator supplied topology, initial public state
and a common clock. Autonomous bulk renewal, asynchronous startup and
operation across independent domains still need measurement.

[ROUTE-006](../experiments/route-006/README.md) started 42 routing
processes at different times in each of four runs. Local retries
established all 52 initial links despite early and rate-limited HELLOs.
After each of four process deaths a local watchdog waited 6.5 seconds
and started a new router with the saved checkpoint and no sessions.
Four adjacent links per router were restored in 108.826 to 118.465 ms
from the new boot. Python and Go verified 4,104 Ethernet frames. All
32 offline probes with old advertisements failed under the new sessions.
All replaced routers in that test were initiators.

[ROUTE-007](../experiments/route-007/README.md) then tested loss of
an answering process, adjacent restarts and two new processes contacting
one surviving peer. Eight routers re-established 19 sessions. Seven
links reversed initiators. Two simultaneous pairs each kept one
handshake. Seven replacements finished in 408.594 to 413.161 ms from
boot and the rate-limited peer took 3,607.183 ms. Python and Go
checked 5,359 frames and 30 completed exchanges. A separate timing
model exposed a missed deadline at the maximum local startup delay.
The host, credentials, ports and checkpoint survived.

[ROUTE-008](../experiments/route-008/README.md) then tested loss of
handshake traffic. In five Ethernet trials a local shim withheld six
captured frames from protocol input. A restarting initiator held
route export until it received a valid advertisement on its new
session. A normal advertisement after the direct reply was lost
enabled recovery in 905.353 ms from restart. Four other trials needed
a fresh handshake and recovered in 3,608.718 to 3,615.615 ms. Python
and Go checked 5,452 frames and 30 completed exchanges. Two consecutive
lost confirmations in a separate model exceeded the recovery bound.
Reordering, loss during active transfers, large autonomous transfers
and separate administrations remain open.

[ROUTE-009](../experiments/route-009/README.md) specifies one outstanding
handshake per configured link. A signed reply must match the current local
attempt to install a session. Python and Go check the same symbolic decisions.
The candidate also checks agreement at both ends of each of the 52 links
in all five retained ROUTE-008 recordings. Python and Go processes took turns
as endpoint and router on one link. All four combinations of device role and
handshake initiator established a common session for a signed announcement
over local pipes. In the [42-node model](../experiments/route-009/README.md#transit-through-go-routers-in-the-42-node-model),
two Go transit routers and 40 Python devices completed 30 request and receipt
exchanges across five schedules. Normalized frame and event histories matched
fresh Python runs, including the temporary switch to the backup route. Two
[additional placements](../experiments/route-009/README.md#active-session-replacement-on-go)
put Go on opposite sides of the restarting link. They completed another
60 exchanges and 15 replacements of installed sessions within a Go router's
lifetime. Six modeled Go restarts reconstructed volatile state in the same
process.

The [separate Go process experiment](../experiments/route-009/README.md#go-router-process-replacement)
then confirmed 12 forced exits and 12 fresh starts over 15 trials. Each
replacement restored its local keys and checkpoint, built new sessions
and forwarded two DATA and two RECEIPT frames. All 90 exchanges completed.
One trial stopped both ends of link 7–13 before either restarted. The clock
and ports remained simulated under one operator. Physical device recovery,
arbitrary reordering and independent implementation remain open.

## Architecture to test

- **Authority.** The registry binds a node to an owner, keys and explicitly
  agreed connection and transit rights. Specify the chain and registry context
  of every identifier. Moving links should keep the node identity. Changing a
  key, owner or registry requires explicit transition and rollback rules.
  Sepolia is a test binding. Specify a registry interface and test migration
  across bindings before selecting a long-term registry.
- **Routing.** Neighbours advertise signed paths. Each node checks permissions
  against verified state and reacts locally to link loss. Rerouting within
  existing permissions must take seconds without waiting for a transaction.
  A change of rights takes effect under the declared finality and freshness
  rules. Measure that delay separately. Start with deterministic ranking.
  Optional predictors may rank permitted routes only. Operation without a
  model must remain fully specified.
- **Delivery.** Carry data directly over links. Keep chain reads out of the
  forwarding loop. Measure bytes, CPU, queues and failures per hop. Document
  every remaining dependency on IP, including bootstrap, time, registry
  updates and management. Label transitional transports explicitly.

## Milestones and exit tests

| Target | Deliverable | Evidence required to advance |
| --- | --- | --- |
| 0.3 | [NET-001-L](../experiments/bcp02-net-001-l/README.md) over Ethernet with live finalized state | Recheck REG-001 run 6 contract code through the pinned light client. Resolve the read-window constraint. Run all F variants with real authorization changes, verify captures and publish L1 timings for revocation and key rotation. |
| 0.4 | [NAME-001](../experiments/name-001/README.md), IRS names resolving to IPvX identities | Specify canonical names, ownership, updates, expiry, negative answers and proof validation. Two readers resolve the same identity from the same state. Test reassignment, stale proofs and conflicting answers without DNS fallback. |
| 0.5 | [ROUTE-001](../experiments/route-001/README.md) through [ROUTE-009](../experiments/route-009/README.md), distributed routing | Two authorized paths, signed announcements, loop rejection, link loss and recovery. Measure convergence, invalid routes, loss and policy enforcement. Test the limits of path length, aggregation and state per router across domains. |
| 0.6 | [COMPACT-001](../experiments/compact-001/README.md), compact data path | Compare setup cost and useful bytes against 0.2 at each hop count. Test session identifiers bound to the peer, path, key epoch and policy, expiry, revocation, replay and restart. Publish throughput, CPU and latency under equal loads. |
| 0.7 | [STREAM-001](../experiments/stream-001/README.md), [STREAM-002](../experiments/stream-002/README.md), [STREAM-003](../experiments/stream-003/README.md), [STREAM-004](../experiments/stream-004/README.md), [STREAM-005](../experiments/stream-005/README.md), [CONTENT-004](../experiments/content-004/README.md), streams and datagrams | Specify application API, sequencing, flow and congestion control, loss recovery, MTU handling and limits. Exercise reordering, duplication, congestion, interruption and resumption. Verify end-to-end contents. |
| 0.8 | BCP-N, starting with [BOOTSTRAP-001](../experiments/bootstrap-001/README.md) | Cold boot from documented public trust material, obtain and advance verified state over native links, discover peers, resolve names and deliver data. Audit all links and fail closed on stale or conflicting state. No hidden IP gateway, DNS, NTP or online vendor service. |
| 0.9 | [INTEROP-001](../experiments/interop-001/README.md), interoperability | At least two independently authored implementations and three independently administered networks. Exchange roles, rotate credentials and reproduce failures. Publish a compatibility matrix, deviations and raw evidence with secrets removed. |
| 1.0 | Open specification and reproducible network | Pass the acceptance exercise below, resolve implementation rights, publish the complete versioned specification, test suite and results, and record the decision under the project's review process. |

A failed experiment remains evidence. Record the failure and the revised
hypothesis before a new run. Offline work on later milestones may proceed
without changing the status of an earlier experiment.

## What a manufacturer must receive

1. A versioned specification with byte layouts, signed inputs, state machines,
   timers, rejection codes, resource bounds, recovery and upgrade rules.
   Define required behaviour independently of the reference code. Include
   positive and negative examples for every mandatory message and profile.
2. Offline test vectors with public test keys, expected outputs, invalid cases,
   interoperability fixtures, a [C99 capture decoder](../experiments/wire-001/README.md)
   and a reproducible procedure.
   The [ROUTE-009 device exercise](../experiments/route-009/README.md#device-exercise-and-c99-interface)
   includes a portable binary task and a separate reviewer archive. The C99
   pending-attempt rule matched all 2,662 operations on the host and three
   emulated CPUs. The [Go slot](../experiments/interop-001/goreceiver/routeattempt/attempt.go)
   used in the routing model produced the same device answer byte for byte.
   The [public router port](../experiments/route-009/README.md#public-router-port-v1)
   accepts one or two independently supplied transit routers. It separates
   the specification and sample registry from the local queue and data-only
   review. Project Go routers completed all 15 trials. A separate replay
   matched 560 readiness and discovery observations across 90 exchanges.
   A [JavaScript router](../experiments/route-009/README.md#specification-only-javascript-router)
   built from the task alone passed the same 15 trials. In ten more trials
   Go and JavaScript exchanged signed frames as neighbours in both placements,
   completing 60 exchanges. The author and reviewer shared one operator.
   The separate [delayed reply experiment](../experiments/route-009/README.md#delayed-challenge-and-confirm)
   delivered a previous CHALLENGE or CONFIRM during a retry, after recovery
   or between transfers. All 36 trials kept the second attempt's session
   for transit after recovery. The first Go runs exposed a difference
   in refusal reporting. One operator and simulated timing limit this result.
   The [two-port exercise](../experiments/route-009/README.md#two-port-session-exercise)
   also covers recovery, route readiness, counters and full Ethernet inputs
   after caller verification. Native C, Go, Rust and C on three emulated CPUs
   matched 3,989 projected events and 51 control rows. All implementations
   share an operator. The [signed local task](../experiments/route-009/README.md#public-verification-of-both-ports)
   adds the public registrations and event times. Go matched all 3,989
   recorded rows after checking the frames against this evidence.
   The [signed C observer and paired edits](../experiments/route-009/README.md#signed-c-observer-and-paired-edits)
   add host and emulated C comparisons with host cryptography. Each of C
   and Python refused 7,706 edited copies across all six observed kinds.
   The separate supplier supplement contains only data and instructions.
   The optional [C and Zig example](../experiments/route-009/README.md#verification-inside-the-device-image)
   checks signatures and constructs registry checkpoints inside the target.
   WebAssembly and three emulated CPU targets each reproduced all 3,989
   original rows from the same public task under one operator.
   The [active WebAssembly router](../experiments/route-009/README.md#active-two-port-webassembly-router)
   then generated and signed its own output on the public port. Two
   WebAssembly routers and both placements with Go completed 414 exchanges
   in 69 simulated schedules on the corrected build. The clock observations
   retain the earlier terminal responses separately.
   The [component lifetime exercise](../experiments/route-009/README.md#two-port-capacity-and-supplier-exercise)
   retains the stop on the 17th HELLO and a bounded correction.
   WebAssembly and JavaScript agreed on 3,075 event positions across
   four placements. A separate internal reader reproduced the four
   answers in Python using only the component task. The exercise and
   the data-only answer comparison are distributed separately.
   In [the in-flight exercise](../experiments/route-009/README.md#in-flight-delivery-during-session-renewal)
   nine ordered pairs of WebAssembly, JavaScript and Go forwarded
   requests and receipts across two outer session changes while
   preserving the central session. The original and repeated series
   completed 3,456 exchanges in 36 trials on a single simulated path.
   In [the two-path experiment](../experiments/route-009/README.md#four-routers-on-two-disjoint-paths),
   the same guest build ran at all 24 eligible two-port positions.
   Across 324 trials with 36 disjoint path pairs, 216 process stops
   led to 216 confirmed retries. All 1,664-byte objects matched.
   The [next block](../experiments/route-009/README.md#return-after-the-timer)
   experienced a second loss in six timer-only trials. A candidate
   policy continued over the backup in six matched trials. A further
   six returned to the original path after a transient omission and
   new signed announcements. The policy remains experimental.
   In [the restart exercise](../experiments/route-009/README.md#restarting-a-router-on-the-primary-path),
   288 process replacements restored two adjacent sessions and kept
   the other twelve unchanged. Three mixed rotations and three
   single-implementation series completed 4,032 exchanges. When full
   announcements arrived late, both endpoints reported no authorized
   route during the gap. After renewal both directions delivered on the
   restored path. The exercise includes separate supplier and review
   packages. All runs used local processes and synthetic clocks.
   Physical and independently authored implementations remain open.
   The [unsent block experiment](../experiments/route-009/README.md#a-block-offered-while-both-routes-are-unavailable)
   added an application request during the gap. In 72 trials, 12 blocks
   started just before their deadlines and reached the receiver once.
   The other 60 stayed unsent after expiry, cancellation, a changed
   snapshot or a clock failure. A fresh repeat matched. This conservative
   local rule still needs a decision about unrelated registry updates.
   In the [offline endpoint assignment](../experiments/route-009/README.md#offline-endpoint-assignment-for-a-device-implementer),
   C99 and Python agreed on 12,060 decisions and all 282 released
   blocks. The implementer received only the assignment and cases.
   The exercise supplies trusted inputs and uses one project team.
   A [paired permission experiment](../experiments/route-009/README.md#which-registry-updates-may-a-pending-request-survive)
   retained 24 more final requests in 96 cases per policy when only
   the height or unrelated registrations changed. A separate local
   contract comparison confirmed 8 of 16 requests against 2 of 16,
   including a withdrawn edge outside both grants. Repeats matched.
   These are offline sender experiments under assumed trusted updates.
   Delayed publication across participants and independent implementation
   of this candidate remain open.
   In [512 staggered updates](../experiments/route-009/propagation-method.md)
   the 14 active participants installed the new state at distinct times.
   Among 176 unconfirmed starts, 120 had a write at the recipient and
   56 had none. The [device exercise](../experiments/route-009/README.md#per-node-registry-updates)
   matched the signed trials on all 512 rows in C99. The first attempt
   used only the description and timing table. This is still one operator.
   Live state distribution delays and external implementation remain open.
   The [two-request client](../experiments/route-009/README.md#late-receipts-and-a-new-request)
   reported acceptance and completion separately. Across 160 scheduled
   trials, 36 old replies arrived while another ID with identical data
   was waiting. All left the new request active. The first C99 answer
   matched 2,312 local reports. The experiment used two in-memory records
   per flow. It leaves recovery after an interrupted write open.
   The [input exporter](../experiments/interop-001/README.md#pack-the-exercises-for-another-team)
   separates five public exercises and supplementary port and relay checks from
   implementation code and completed answers.
   A vendor can run them without an account, access to the project lab, a
   Relcom-issued secret or a proprietary SDK.
3. Public procedures to bootstrap an independent registry and trust roots,
   exchange policies and join a willing peer under the same rules as Relcom.
   Test with all Relcom services unreachable. Document the remaining trust
   assumptions, resource requirements and partition behaviour.
4. Published implementation and redistribution terms, a process for changes,
   extensions and identifier allocation, a security contact and a conformance
   policy open to independent operators. The [current rights statement](../README.md#content-and-dependency-rights)
   leaves licensing open. Publication alone cannot close this requirement.

## Acceptance exercise

Use three independent operators at separate sites, several dozen nodes and
two disjoint transit paths. An external team implements from the specification
and public vectors without copying the reference implementation. Exchange a
client and router between implementations. Start with IPv4 and IPv6 disabled
on the participating stack, including its registry and naming path.

Register a new node, resolve its peer by name and establish a permitted
connection. Transfer 1,000,000,000 bytes. Stop the active relay mid-transfer.
Verify authorized failover without a new chain write, completion and equal
file digests. Revoke the connection and record the time from submission to
the first refusal, including finality and each node's first observation.
Reject further traffic within the predeclared bound. Repeat with the other
implementation originating the transfer.

Before running, publish the topology, resource limits, timing bounds, controls,
expected failures and verification method. Retain the source revisions, public
configuration, captures and independent reproduction report. Distinguish a
verified native link from any IP-based underlay. No claim of global scale or
performance superiority follows from this exercise.
