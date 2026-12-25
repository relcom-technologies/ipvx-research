# Road to IPvX 1.0

**Any manufacturer must be able to implement IPvX in an operating system,
router or device, independently of Relcom.** A conforming network must be able
to start, admit peers, resolve names, forward traffic and recover after failure
with Relcom offline. This is the release criterion.

Work plan recorded 2026-12-18. Milestone labels below are planning targets.
They do not assign wire versions, adopt an RFC, grant a licence, authorize a
run or claim a release. [BCP 0.2](proposals/bcp-0.2/README.md) remains the
experimental wire profile. Preserve its vectors and results.

The [first architecture working copy](ipvx-architecture-draft.md) sets out
the proposed independent implementation exercise. Its intended category is
Experimental. This is a pre-submission document with no IETF status.

The [map of remaining work](ipvx-1.0-remaining-work.md) lists every exit
condition below with its evidence and gaps. Outside implementers start
[here](external-implementers.md).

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
refresh rule remained open. On 2026-12-19 the [first diagnostic](../experiments/bcp02-net-001-l/preflight/diagnostic-start-20261219.json)
stopped at a non-executable mount. In the [next authorized series](../experiments/bcp02-net-001-l/preflight/diagnostic-checkpoint-20261219.json)
Helios 0.12.0 passed the hash and version gate, then the combined
checkpoint check failed before sync. No contract reads took place.
The recorded code cannot distinguish which condition failed. A new
[offline parser](../experiments/bcp02-net-001-l/preflight/checkpoint.py)
separates the reasons for a future check. NET-001-L has no live delivery result.

On 2026-12-20 the [diagnostic runner](../experiments/bcp02-net-001-l/preflight/series.py)
was tested with synthetic sources and a simulated client. It keeps both pinned
requests, records relative epoch order on a root mismatch and requires all four
window closures. This test did not contact Sepolia. The [offline timing trial](../experiments/bcp02-net-001-l/publication_budget.json)
counted 12 adapter operations in eight batches for the deployment alone and 32
in 13 batches for three nodes, four edges and two policies, plus a separate
readiness probe in both cases. With injected delays the writer could report
success after its six seconds had elapsed. It now rechecks time after the
pipe writes and after the shared marker. Each node still checks at use.
These boundaries do not predict live latency or establish a refresh schedule.

The [source and delivery follow-up](../experiments/bcp02-net-001-l/preflight/compatibility.md)
identified a second response shape in the Checkpointz v0.32.0 source. The
deployed version is unknown. A separate proposal pins that format before
lookup. There is no automatic switch or change to the default. Both formats
passed four simulated windows with the run 6 runtime hashes. In a separate
[replay](../experiments/bcp02-net-001-l/window_delivery.json) of the 234
archived probes, three cores exchanged data and receipts in the first
three windows and refused state on the injected fourth failure. An idle relay
missed two updates and then rejected the queue. With a one-second local
timer, each core consumed all 231 publications without packet arrivals and
the first transfer succeeded. All processing costs were simulated.

Later on 2026-12-20, one authorized [read-only series](../experiments/bcp02-net-001-l/preflight/diagnostic-20261220.json)
used the pinned three-checkpoint response for the second source. Both
sources agreed at epoch 369842. Helios 0.12.0 verified all three contract
runtimes and immutable links in four distinct finalized blocks. All four
windows closed. Probe-to-verification spans were 541, 169, 407 and 245 ms.
The first includes bootstrap. There were 360 to 371 seconds between the last
ready sample and the next opening. The unconditional 300 s refresh of version 0.1
was not met on this schedule. No registry selection for A/R/B, packet delivery,
wallet or transaction was involved. Earlier failures remain unexplained.
The [offline journal check](../experiments/bcp02-net-001-l/audit_diagnostic.py)
verifies timing and event consistency. No raw proofs were retained.
On 2026-12-24 the owner accepted the 0.2 refresh rule on this evidence. It
tolerates one missed window, not two, and does not authorize a run.

An [offline replay of all 244 probes](../experiments/bcp02-net-001-l/refresh_replay.json)
distinguishes the unconditional 300 s interval in 0.1 from the 0.2 proposal.
The latter requires a full read at each transition to ready and every 300 s
while continuously ready. Each of three local cores accepted four distinct
snapshots and 232 repeats. Under unchanged permissions, data and receipts
passed in the four windows and at three intervening 300 s boundaries.
A [separate local EVM replay](../experiments/bcp02-net-001-l/test_refresh_cycle.py)
on the same schedule produced two policy refusals and a key refusal at the
relay. Full-read costs were simulated, using deployment-only spans.
Live selection costs and revocation latency remain unknown. The proposal
is still open and NET-001-L has no live delivery result.

The [registration replay](../experiments/bcp02-net-001-l/test_registry_scope.py)
uses node numbers 4, 5 and 6 allocated by the local contracts. Three cores
checked the initial snapshot and a reverse withdrawal. Data and a receipt
arrived before the withdrawal. The relay then refused a fresh receipt.
A [second packet run](../experiments/bcp02-net-001-l/selected_packets.py)
continued through both remaining changes. Forward data still arrived until
the R-B withdrawal. After key rotation, the relay rejected an old-key HELLO
and accepted the new one for a challenge. This does not reauthorize a route.
A second reader in JavaScript checks [four internal snapshot bodies](../experiments/bcp02-net-001-l/selection-vectors.json).
Both readers belong to this project. Inclusion and finality were simulated.

The [pre-publication test](../experiments/bcp02-net-001-l/test_inclusion_prefix.py)
checks 43, 46, 49 and 52 journal entries before releasing each stage. The
closed audit still needs all 53 entries. On a separate branch, altering the
header at 126 broke the link from checkpoint 130 to the receipt at 122.
All three readers refused state. The offline run models LC finality and
the two EVM senders. The normal verifier rejects those artificial signatures.
[Replaying the relative block heights](../experiments/bcp02-net-001-l/setup_span.mjs)
of the 21 setup operations from REG-001 run 6, the longest synthetic path
spanned 185 links before adding any trailing blocks. Three readers accepted
512 links and rejected 513, both below the 16 MiB proof bundle limit.
A [single synthetic receipt](../experiments/bcp02-net-001-l/proof.test.mjs)
also passed with ordinary sender recovery. Live latency remains unmeasured.

The [combined offline run](../experiments/bcp02-net-001-l/delivery_evidence.py)
records each permission change after the actual relay decision. The first
read at R starts the local deadline. A later read cannot restart it.
The key change now exercises DATA on the first hop, with HELLO checked
separately. The timing model rejected a 20,001 ms delay and a schedule
that exceeded 1,200 seconds of active time. The passing schedule used
different synthetic submission times. Neither schedule measures live L1.

In a [separate local test](../experiments/bcp02-net-001-l/test_l1_cycle.py),
the relay's actual refusal after each cumulative change was passed to the
L1 timeline. A correct policy refusal at 20,000 ms qualified. At 20,001 ms
it did not. Expired frames and an unavailable reader did not qualify either.
Times and finality were simulated. Live revocation delays are still unknown.

The [local N08 rehearsal](../experiments/bcp02-net-001-l/n08/README.md)
tested Linux filtering and recovery with a synthetic registry. A cached
reply despite the block is an inconclusive outcome. The first answer and the
cleanup check now reach a [separate one-use file](../experiments/bcp02-net-001-l/outage_evidence.py)
before they are judged. This was tested offline only.

In the [local state delivery check](../experiments/bcp02-net-001-l/README.md#односторонняя-передача-состояния),
three separate node processes committed the next registry checkpoint in the
control run. When one node exited during setup for the next update, the
writer stopped on its closed pipe. After writer exit, all six surviving
nodes across three trials refused state, including three that had already
received the new record. Concurrent reads before writer exit, the VM and
live finalized state remain untested by these trials.

A follow-up paused the writer between writes. At one instant, nodes could
return different checkpoints (164 and 132). The three-reader variant now
invalidates a shared publication marker before polling and releases the
sequence only after all three signed records have been written. Across five
local trials, all 27 reads during pauses refused state. A prepared receipt
was refused during the update and denied by policy after withdrawal. This
checks the read boundary on one host. It cannot cancel an operation already
in progress or commit three journals atomically.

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

[BOOTSTRAP-007](../experiments/bootstrap-007/README.md) separates
device and witness key creation from public assembly. For each of
two fresh lab profiles all five eligible witness subsets yielded
the same two checkpoint identities. The earlier Python and Go
readers accepted all ten constructed transcripts after the temporary
key stores were discarded. A same-team implementation written from
the manual agreed on 44 cases. Both heights were authorized in
advance. Authenticating the initial roster across independent
administrations and issuing live changes remain open.

[BOOTSTRAP-008](../experiments/bootstrap-008/README.md) separated the
two decisions across witness restarts. All four signed the initial state.
Three signed the later withdrawal and refused a conflicting successor
for the same stored state. Two earlier readers accepted both public
transcripts. Both captures retain a common three-slot quorum at both
heights. One operator controlled the storage and simulated absence.
Rollback by the storage owner and independent decisions remain open.

[BOOTSTRAP-009](../experiments/bootstrap-009/README.md) recovered six
withdrawal votes from separate local journals after four process kills
and two losses of local approvals. In four trials a relay received the
signed change before transmitting the first pending DATA. No bytes
reached the receiver in the withdrawn direction. The opposite direction
worked and all four unchanged controls returned receipts. The C and Go
assemblers agreed on 92 cases with separate signature groups. This used
memory sinks and an honest journal under one administrator. Loss of
both stores, independently operated witnesses and actual propagation
delay on physical links remain open.

[BOOTSTRAP-010](../experiments/bootstrap-010/README.md) withheld an
already signed withdrawal. Eight first packets arrived at 4499 ms on
the old permission. Eight stopped at or after the experimental 4500 ms
deadline. Four other relays saw the change and four had incomplete
support. All eight stopped. In 24 trials a public copy restored the
permitted direction without another signature. No duplicate extended
the deadline. The time limit is local to this synthetic experiment.
Real clock bounds and propagation remain open.

[BOOTSTRAP-011](../experiments/bootstrap-011/README.md) issued eight
successive statements per deployment. Timely renewals kept both
directions open through the initial deadline. Across twelve recoveries,
all 144 probes during catch-up stopped, including those made under a
fresh intermediate permission while a later withdrawal was known.
Eight packets still passed when the relay had no notice at all.
In a separate route test, 120 of 1000 equality checks differed under
direct conversion to seconds. The local binary clock adapter and Go
integer checks agreed at all three tested ages. A fresh run reproduced
the 712 scheduled outcomes. Unscheduled renewal, a trusted clock after
restart and physical delivery under independent authority remain open.

[BOOTSTRAP-012](../experiments/bootstrap-012/README.md) replaced that
preapproved schedule with one local decision at a time. Two deployments
and twelve paths recorded 816 attempts. Of 528 delivered packets, 18
passed after withdrawal while the relay had no notice. Twenty attempts
never reached a relay because the sender's route had expired. In paired
repeats an immediate signed refresh on recovery restored four deliveries
and four correct policy refusals. The number of late sends stayed the
same. This used one operator, an exact synthetic clock and eight heights.
Sustained issuance, time after reboot and external authority remain open.

[BOOTSTRAP-013](../experiments/bootstrap-013/README.md) restarted a
separate eligibility process twelve times while the packet actors stayed
live. A cold start required fresh signed time and a matching installed
registry. With prompt reports of a withdrawal, none of 76 probes in that
direction passed. In a separate comparison, 16 of 64 passed while all
reports still named the old checkpoint. In the longest delay the last
delivery was sampled 1499 model milliseconds after withdrawal. The old
grant expired at 1500 ms. That interval depends on its age at withdrawal.
No guarantee about real time, hardware reboots or notice latency follows.

[BOOTSTRAP-014](../experiments/bootstrap-014/README.md) measured elapsed
time on one host. Four paths ran concurrently while three local witnesses
signed a change. Each path still sent three probes in the affected
direction during signing. After issuance, delaying the full update by
700 ms allowed 14 late sends across two trials. An immediate signed
notice prevented those sends but held up 14 permitted reverse probes.
With unchanged device keys and name proofs, a 412-byte update reconstructed
the full 939-byte record without a reverse refusal. A cache miss required
both frames. The controller scheduled fallback. Receiver-driven recovery,
changes to the evidence and independently observed delivery remain open.

[BOOTSTRAP-015](../experiments/bootstrap-015/README.md) replaced that
scheduled fallback with a signed request for a specific checkpoint.
In 912 local probes across two deployments a relay with no cached support
installed the record after one request, or two when the first request
or reply was withheld. With no provider it stopped after three attempts
and remained closed in both directions. Thirty-six affected frames
went out during issuance, none after issue in the recorded run.
The query costs 115 bytes. Without loss the short form saves bytes only
above 50% cache hits. This trial kept the process and target fixed.

[BOOTSTRAP-016](../experiments/bootstrap-016/README.md) forced 18 process
restarts across ten local trials. The relay retained its request budget.
After a higher signed notice, four arrivals of the older record filled
history without reopening traffic. Six of 12 permitted deliveries used a
preapproved replacement relay key pair. Three additional Linux VMs
reproduced the outcomes. The [four collections](../experiments/bootstrap-016/portability/README.md)
contain 144 distinct public keys and 96 sessions. Time was simulated.
No traffic passed between hosts. Physical power loss, changing name
records and a transition controlled by separate operators remain open.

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

[INTEROP-008](../experiments/interop-008/README.md) gives a client the
object length and digest and supplies arbitrary content one record at
a time. Go and Python matched the planned results for all 32 offline
histories. Of 456 steps, 52 compared previously stored bytes. No final
acknowledgement was issued for a bad digest. This is a proposed interface
after authentication. It leaves the lab IXO2 opening unchanged. Independent
implementation and an exchange over real links are still required.

In a [separate internal trial](../experiments/interop-008/trial/README.md)
a third receiver written from the input archive alone matched all 32 cases
on its first submission. The 15 successful files survived readback. The
17 failed transfers left no files. The [two-process exchange](../experiments/interop-008/transfer/README.md)
then transferred 1,000,000,000 bytes from Python to Go after losing the
eighth chunk of a batch, and back from Go to Python after losing the
last acknowledgement. Both reopened files matched the digest fixed
before the test. Local pipes and scripted losses exercise the client
interface only. No live relay failed in these runs.

The [framed exchange](../experiments/interop-008/ports/README.md) carried
two distinct 40,961-byte files in IXB2 records. Both directions recovered
from each of the two scripted losses. Six C relay instances per path
forwarded DATA and ACK records. A team member working from the public
inputs alone reconstructed both files from 1,204 Ethernet frames in four
captures. The supervisor supplied time, grants and metadata locally.
The IXO2 opening still assumes patterned content.

An [isolated Linux repeat](../experiments/interop-008/ports/linux.md)
carried every frame over virtual Ethernet pairs. Each received copy
fed the next step. Across four fresh transfers both the TX and RX
counters matched all 1,204 frames and 1,457,778 bytes. Unused links
and loopback stayed idle. One supervisor still scheduled the exchanges
and withheld the chosen records after the last link.

In the [relay interruption trial](../experiments/interop-008/ports/relay-stop.md)
the supervisor stopped the process for node 7 after it accepted a DATA
frame or final ACK and before it released the next frame. The four
transfers recovered on the second path. The exact final ingress and
1,190 captured frames matched the plan. These 40,961-byte transfers
used a simulated timeout. The billion-byte acceptance exercise still
requires autonomous recovery on independent networks.

In a [separate repeat](../experiments/interop-008/ports/sender-clock.md)
both senders detected missing ACKs with local monotonic clocks. The
four retries began 3,795 to 13,631 µs after their original deadlines.
The alternate grant was extended during both final ACK waits. Both
files matched on disk. A single supervisor still supplied the paths,
grants, receiver and relay times, and file metadata.

[INTEROP-009](../experiments/interop-009/README.md) specifies the sender's
decisions across 50 histories. The Go and Python ports, an executable
decision table and a Node.js program written from the two public inputs
agreed on all 509 steps. Thirteen histories completed. In 37 the sender
had to stop. This checks local decisions after authentication and leaves
the choice of platform and programming language to the implementer.

[STREAM-006](../experiments/stream-006/README.md) proposes IXO3 for
arbitrary files. Two in-memory BCP exchanges delivered file metadata
over disjoint paths. Python and Go verified both receipts and agreed
on the length and digest. A local receiver accepted the two matching
files and rejected both modified copies.

[STREAM-007](../experiments/stream-007/README.md) carried IXO3 over
virtual Ethernet and used its file metadata and keys for bulk traffic.
After a relay stopped midway through each 1,000,000,000-byte transfer,
Go and Python recovered in 1.005280 and 1.004191 seconds. The driver
verified both complete files. All four short trials also passed. One
controller issued grants. The [vendor replay](../experiments/stream-007/replay.md)
provides six control captures and their bulk samples. From these inputs
the four short files can be reconstructed in full. Only 33,280 distinct
bytes per large file were captured. The replay has no score.

[STREAM-008](../experiments/stream-008/README.md) proposes a fixed
seven-second receiver window after the final primary ACK. With live
authorization the two local ports can now handle a delayed retry
beyond the legacy six-second window. They kept the sender's original
deadline and rejected an incomplete two-chunk replay. These checks use
logical time. Elapsed-time checks follow in STREAM-011 and STREAM-012.

[STREAM-009](../experiments/stream-009/README.md) checked local grant
renewal after a signed synthetic change on 42 in-memory BCP cores.
All twelve old grants became unusable. Preserving both rights allowed
four fresh grants. Withdrawing either direction denied all eight
renewal attempts. That experiment ended at the controller.

[STREAM-010](../experiments/stream-010/README.md) delivered signed
changes to fourteen active IXO3 workers over private Ethernet in 24
scheduled trials. In eight controls the same queues resumed under
fresh grants and both endpoints verified the file. All sixteen
withdrawals stopped the held DATA or ACK within 7,606 µs of the
start of local signing. A receiver can already hold bytes that the
sender has no confirmation for. Concurrent changes, missing notices,
real registry finality and independent operators remain open.

[STREAM-011](../experiments/stream-011/README.md) measured the fixed
receiver window with separate Go and Python processes. Both ports
accepted a matching two-chunk retry after six seconds. Silence caused
local closure at the earlier of grant expiry and the receiver limit.
A stalled second chunk earned no ACK. These eight trials use pipes.

[STREAM-012](../experiments/stream-012/README.md) coupled both endpoint
clocks to twelve relay instances. All six 40,961-byte transfers completed
after a relay process stopped. In the two delayed cases the sender
accepted the replacement digest after 6.216875 and 6.233448 seconds.
The [public replay](../experiments/stream-012/replay.md) supplies six
captures and both clock sequences. A single operator provided the
grants, simulated links and queue delay. Verification over independent
networks with live registry decisions remains open.

[STREAM-013](../experiments/stream-013/README.md) chooses a pair of
paths at the source using its own current advertisements and policies.
The peer must still have a live return path. Python checked both IXO3
receipts on the in-memory fixture. Go and Python agreed on the
[local choice exercise](../experiments/stream-013/plan.md). The ranking
inputs alone convey no authority.

[STREAM-014](../experiments/stream-014/README.md) connects this decision
to actual file reads, authenticated paths and the two endpoint clocks.
All four 43,520-byte transfers between Go and Python completed after
the simulated loss of a transit site. The last two-chunk batch required
a signed route refresh in both directions of transfer. The controller
used one synthetic registry view on a single machine. Independent
renewal across separately operated networks still needs testing.

[STREAM-015](../experiments/stream-015/README.md) moves the renewal
request into the file sender and each grant into one of eight
processes on the surviving path. With both signed directions complete,
Python and Go each retried the last 2,560 bytes and received the final
digest. A lost request left zero grants extended. A lost answer left
four grants extended. Neither loss let the sender retry. All six
trials ran on one host with one operator, a synthetic registry and
common setup.

[STREAM-016](../experiments/stream-016/README.md) holds a renewal
or a repeated file frame at a relay after authentication. In 16 trials
a local signed withdrawal stopped release. Four changes of checkpoint
with unchanged permissions also stopped the pending item. In both
trials where no participant learned of a withdrawal the final ACK
still reached the sender. All eight unchanged controls succeeded.
All 30 files had already arrived. The single-host fixture cannot
bound stale permissions through repeated renewals or partitions.

[STREAM-017](../experiments/stream-017/README.md) bounds repeated
renewals by the remaining age of the earlier registry header. In 16
trials with deterministic clocks, the sender accepted the final ACK
one microsecond before expiry and refused it at expiry in both
directions. A one-second younger header allowed the same ACK.
All eight participants refused an excessive grant in each direction.
Unseen withdrawals still leave a window for use. The length of that
window in a live deployment, separate operators and real clocks
across machines remain open.

[STREAM-018](../experiments/stream-018/README.md) split the release
decision across eight C99 and Go processes with separate simulated
clocks and registry views. In 18 of 22 trials one queue withheld a
retry or acknowledgement while the other seven still permitted use.
All four controls confirmed delivery. The receiver already had the file
in every trial. No result bounds the delay before learning of a withdrawal.
Both project responders matched 151 offline histories each.

[STREAM-019](../experiments/stream-019/README.md) sent up to 32 batches
before waiting, with one ACK per batch. At a modelled 25 ms wait, only
width 32 completed the billion-byte object in both directions within
the scheduled budget, including after relay loss. This left up to
327,680 bytes unconfirmed. Of 24 large cases, 16 completed and eight
hit the guard. All 24 short trials with a local withdrawal or unavailable
state stopped without switching. Files and readback were real. The
clock, permissions and loss were synthetic. A fixed group does not
provide congestion control. No packets passed between machines.

[STREAM-020](../experiments/stream-020/README.md) moved the 32-batch
group to 14 separate processes on a local Ethernet fixture. Both
directions completed a billion bytes in each of three cases. After a
relay stopped, the recipient compared either 8,960 or 327,680 bytes
already in the file with the retry and appended no repeats. The driver
reopened and checked the file. The archives preserve all short ingress
and 53,760 unique payload bytes per large trial. The two paths shared
a registry fixture, a control process and one kernel. The endpoint
selected the alternate after a timeout. It did not discover a new
route. No wide-area delay was injected.

[ROUTE-005](../experiments/route-005/results.md) ran 42 separate BCP
processes with fresh keys on 52 links. After startup, each worker
managed its own neighbour sessions, advertisements and route cache.
With one branch missing refreshes both endpoints used the other branch.
With both stale they sent no DATA. Fresh announcements restored the
primary. Python and Go replayed all 1,799 frames and signed observations
from three runs. One operator supplied topology, initial public state
and a common clock. This trial used short application messages.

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
Reordering and restarting the routing process during an active
large transfer still need measurement.

[STREAM-021](../experiments/stream-021/README.md) combined 42 local BCP
processes with 14 bulk workers. Each selected node checked both directions
of its path before granting its own worker use. No common process issued
refreshes. All twelve files arrived. In each interrupted billion-byte
transfer the alternate still carried new groups after the last primary
grant expired. Python and Go replayed the signed control observations.
The stopped process handled bulk forwarding. Its BCP participant kept
receiving announcements and ceased forwarding them. The peers used a
common clock, public test keys and a synthetic registry under one
administrator. A restart during transfer, a live policy change and
operation across independent networks remain open.

[STREAM-022](../experiments/stream-022/README.md) stopped a router's BCP
process and forwarding worker together in eight of twelve trials.
Both waits confirmed SIGKILL before the sender's retry deadline.
All files arrived. In 48 subsequent rounds the taps recorded 96
announcements into the failed node without a logged receive. The four
interrupted billion-byte transfers each carried at least 390,187,520
bytes in groups started on the alternate after all primary permissions
expired. The outage occurred at a controlled boundary on one shared
host. Both routes were already open. Replacing the lost participant,
changing its rights during transfer, and testing physical outages with
independent operators remain open.

## Research criteria from the twelve individual Internet-Drafts

This review adds acceptance criteria to the IPvX 1.0 work plan. The document numbers
below follow the [catalog](../rfcs.html#internet-draft). They identify the three
revision 02 drafts (architecture, bootstrap, identity), seven revision 01 drafts
(packet, neighbor, routing, transit, naming, transport, Ethernet) and two revision
00 drafts (security, interoperability). The item numbers identify the 21 review
comments. The comparison uses the project tree at `4b147226ba53`. Historical
experiment records keep their original profile and outcome.

**Evidence boundary.** The [Sepolia preflight](../experiments/bcp02-net-001-l/preflight/diagnostic-20261220.json)
verified the run 6 contract code and links in four finalized windows. Its gaps
exceeded the original 300-second refresh target. It carried no application traffic.
[STREAM-022](../experiments/stream-022/README.md) transferred real files on one
Linux host with shared administration. The [bootstrap vectors](../rfc/draft-shkittin-ipvx-bootstrap-00-vectors.json)
are synthetic. This review records no new measurements. The external operator,
independent implementation and live NET-001-L acceptance criteria remain open.

### From initial trust to an authorized path

- **1. Fork boundary (1, 2).** The [RPC adapter](../adapters/bcp02/reader.py)
  lists the beacon response formats it accepts. The [adapter tests](../adapters/bcp02/tests/test_reader.py)
  include rejection of an unsupported fork. This is separate from the IXBE
  proof encoding, whose documented example is Electra. For the next verifier
  comparison require the Electra fixture result and `BLOCKED` for an unsupported
  binding. A Gloas result needs its own versioned format and fixture linking
  the authenticated block hash to the execution header containing time and state
  root. The earlier Helios reads do not demonstrate that binding.
- **2. First neighbor versus full path (1, 2, 7, 8).** The 18 storage words
  cover the A–R neighbor decision. [BOOTSTRAP-002](../experiments/bootstrap-002/README.md)
  exercised startup on virtual Ethernet using a test witness and supervisor.
  [ConnectionPolicy](../contracts/bcp02/src/ConnectionPolicy.sol) and the
  [offline composition](../integration/bcp02/README.md) supply the reference
  for directed grants and edge-version pins. For the proposed fixed-topology
  experiment, record what each router installs locally, then verify B, both
  directions of each link, AB and BA connection permissions and their edge
  pins at the same chosen state. For optional name lookup, independently pin
  the naming root and verify the proof (up to 8,310 bytes in nine parts).
  Score neighbor admission, the first delivered DATA, and the returning RECEIPT
  separately. Automated naming-root distribution needs separate evidence.
- **4. Profile and first HELLO (1, 2, 10, 12).** In the authors' offline
  [Bootstrap §7.2](https://datatracker.ietf.org/doc/html/draft-shkittin-ipvx-bootstrap-02#section-7.2)
  example the 72 allow frames lead to the expected signed HELLO as frame 73
  (282 bytes without FCS). Deny permits no HELLO. The [profile constructor](../lightclient/bcp02/light.py)
  distinguishes BCP-T light-client mode 2 from mode 1. In a two-endpoint
  comparison require both peers to derive the same mode 2 profile independently,
  record their local decisions and complete HELLO, CHALLENGE and CONFIRM only
  after admission. Traffic over an IP-free Ethernet link does not establish
  BCP-N trust acquisition.
- **6, 16, 17. Admission, masks and length (2, 3, 4, 5, 7, 9).** The [state
  model](../bcp/state.py) checks identities, bilateral rules and path policy.
  The base neighbor decision checks the two directions without the requested
  class, size or configured cost ceiling. Path processing checks class and size
  subsequently. Coverage of the revised pre-session decision remains open. Compare the decisions of both peers using
  the expected rules and order of tokens, owners, roles, epochs, both consents,
  nonzero versions, requested class, actual size and configured cost ceiling.
  Match each supplied version independently, allowing different versions in the
  two directions. For classes 0, 1, 2 the masks are 1, 2, 4. Record the allow
  or deny decision before any send. The bootstrap test requests 128 ciphertext
  octets under a 1,500-octet grant. A full stream record contains 128 application
  octets plus 72 header and 16 tag octets, so its permission must cover 216.

### Trust over time

- **7, 20. Owner and operator (1–3, 11).** The [node registry](../contracts/bcp02/src/NodeRegistry.sol)
  records the two public operational keys. [REG-001](../experiments/bcp02-reg-001/README.md)
  observed registry changes, and [BOOTSTRAP-016](../experiments/bootstrap-016/README.md)
  exercised one relay key change with locally provisioned material. In the
  independent setup the operator installs the agreed profile, clock and trust
  input and generates the signing and encryption pairs on the node. Record
  separately the owner's public registration, epoch change and fresh session
  under renewed authorization. Record only public evidence.
  [Bootstrap revision 03](https://datatracker.ietf.org/doc/html/draft-shkittin-ipvx-bootstrap-03)
  clarifies the two roles. Section 6.3 reads the record owner's address at
  `m(k,2)`. The operator independently verifies the history and installs
  the recovery checkpoint, as described in Figure 7. Record these roles
  separately when comparing implementations.
- **8, 13, 15. Continuity, recovery and initial trust age (1–3, 11).** The
  [light-client adapter](../lightclient/bcp02/light.py) returns execution state
  together with the beacon slot and root. The [candidate screen](../experiments/bcp02-net-001-l/preflight/beacon.py)
  bounds checkpoint age and the [LC profile](proposals/bcp-0.2-light-client/profile.json)
  requires an independently supplied checkpoint. In the IXBE trial persist
  both the finalized beacon slot/root and execution number/hash/state root/time.
  Reopen after restart and require evidence of ancestry. Two independently
  verified incompatible finalized roots at one slot give persistent `CONFLICT`.
  Expired trust, loss of rollback protection or a history gap that cannot be
  bridged require `RECOVERY`. Verification resumes only on independently
  established trust. Apply the shorter of 14 days and the configured local
  trust period, observing the exclusive expiry even after a neighbor update.
- **5, 14. Refresh and trusted time (1–4, 8, 12).** The [publication tests](../experiments/bcp02-net-001-l/test_state_pipe.py)
  and [window replay](../experiments/bcp02-net-001-l/window_delivery.json) cover
  local refusal and queue behavior. [NAME-001](../experiments/name-001/README.md)
  has a separate time rule. For integrated mode 2 verify both C and L using
  execution time `t <= lo` and `hi - t <= M <= 1800` seconds. The five-second
  packet issuance tolerance does not extend this bound. From refresh start
  suspend dependent handshakes, forwarding, delivery, sends and receipts,
  continue independent grants, and revalidate queued work at release. Record
  start, completion and first allowed/refused use at each node. Count the
  entire hold in both failover and transfer times.

### Choosing a route and measuring delivery

- **3, 10. Ordering and alternate on retry (1, 6, 9, 12).** The
  [selection exercise](../experiments/route-001/select_path.py) orders eligible
  paths by total cost, hop count, token sequence, rule-ID/version sequence
  and first session ID. The underlying [core candidate list](../bcp/core.py)
  sorts on the first three criteria only. The selector implements the full
  ordering and its tests use pre-established sessions and synthetic state.
  In the distributed trial compare the chosen path for opposite advertisement
  arrival orders. On the first unanswered attempt select another eligible
  first router for that request at the next permitted retry. Keep the existing
  five-second route expiry independent of the request timer. Record one
  application delivery and a valid receipt; also record the control with no
  eligible alternate. Apply the ten-second target only with a ready alternate,
  detection within five seconds and enough time left for retry and delivery.
- **9. Transfer profiles and the billion-byte claim (1, 9, 12).** The
  strict BCP profile allows one outstanding DATA per session (send at 0, 5
  and 10 seconds, stop at 15). [STREAM-001](../experiments/stream-001/README.md)
  has an application window up to eight and successive waits of 1, 2 and
  4 seconds. STREAM-022 has a distinct 32-reply grouping experiment. Its
  four interrupted billion-byte trials completed in both directions with
  matching file digests. The first replacement reply arrived 0.993–1.003
  seconds after the signal request. Carry those observations forward under
  that experiment's profile only. For the external trial predeclare one
  retry schedule, distinguish route expiry from first delivery via the alternate,
  and record independent endpoint file digests for exactly 1,000,000,000
  application octets in both directions. Include holds, retries and final
  receipt in elapsed time.

### What two independent readers must agree on

- **11, 12. Framing and artifact provenance (1–12).** [WIRE-001](../experiments/wire-001/README.md)
  reads BCP frames in C and explicitly stops at parsing. Compare Ethernet
  dispatch for EtherType `0x88B5` by the IXBS/BCP0 magic and derive the
  262-octet deployment context independently using the declared trust mode.
  Freeze the normative source identifiers and digests before comparison:
  the companion [bootstrap data](../rfc/draft-shkittin-ipvx-bootstrap-00-vectors.json),
  [packet vectors](proposals/bcp-0.2/vectors.json) and
  [name vectors](../experiments/name-001/vectors.json) serve different
  questions. The cited project revision is `c26a4b573b78`. Keep the
  bootstrap companion's original `-00` identifier. Record which external
  JSON layouts the implementer needed and where prose or examples were
  insufficient, separately from any byte-for-byte matches.
- **18, 19. Outcomes and N29 (4, 8, 12).** [NAME-001](../experiments/name-001/README.md)
  distinguishes proven absence from unavailable evidence. The [published
  packet erratum](proposals/bcp-0.2-implementation-notes.md) and
  [offline core results](../bcp/evidence/offline-checks.json) distinguish the
  original N29 result `AUTH_FAILED` from the separately recorded rebound
  fixture result `INVALID_PAYLOAD`. The RFC review participant separately
  reported eight standard BCP tests with the 50 vectors at `4b147226ba53`,
  plus local execution of both review inputs with fresh context. The observed
  codes were 6 and 19 and both digests matched the archived core results.
  This is a report from the same project. An independent implementation must
  report each first applicable error, retain the original fixture, and record
  admission, local packet errors, name outcomes and actual wire responses
  separately. A failed lookup before sending emits no response packet.
- **21. Evidence wording (2).** Use the [Bootstrap implementation
  status](https://datatracker.ietf.org/doc/html/draft-shkittin-ipvx-bootstrap-02#section-8)
  to distinguish completed checks on fixtures and Sepolia reads from the
  proposed integrated exercise. Require the raw observations, exact profile
  and source revision for each new claim. The review wording and publication
  of twelve individual drafts do not close a test gate.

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
  [The routing and attestation proposal](../rfc/0005-routing-and-attestation-roles.md)
  keeps optional policy checks separate from path selection. For example,
  [this sender](../experiments/route-005/evidence/primary/node-1.json)
  went from 12 candidates at best cost 7 to six at best cost 14 and
  back again as announcements changed. Costs are configured weights.
  They do not predict the fastest path. This decision used local state
  without a Relcom API login or a vote on the route. A current authorized
  registry view was still a prerequisite. Testing a live source of that
  state and operating it without IP remain separate milestones.
- **Delivery.** Carry data directly over links. Keep chain reads out of the
  forwarding loop. Measure bytes, CPU, queues and failures per hop. Document
  every remaining dependency on IP, including bootstrap, time, registry
  updates and management. Label transitional transports explicitly.

## Milestones and exit tests

| Target | Deliverable | Evidence required to advance |
| --- | --- | --- |
| 0.3 | [NET-001-L](../experiments/bcp02-net-001-l/README.md) over Ethernet with live finalized state | Recheck REG-001 run 6 contract code through the pinned light client. Resolve the read-window constraint. Run all F variants with real authorization changes, verify captures and publish L1 timings for revocation and key rotation. |
| 0.4 | [NAME-001](../experiments/name-001/README.md), IRS names resolving to IPvX identities | Specify canonical names, ownership, updates, expiry, negative answers and proof validation. Two readers resolve the same identity from the same state. Test reassignment, stale proofs and conflicting answers without DNS fallback. |
| 0.5 | [ROUTE-001](../experiments/route-001/README.md) through [ROUTE-008](../experiments/route-008/README.md), distributed routing | Two authorized paths, signed announcements, loop rejection, link loss and recovery. Measure convergence, invalid routes, loss and policy enforcement. Test the limits of path length, aggregation and state per router across domains. |
| 0.6 | [COMPACT-001](../experiments/compact-001/README.md), compact data path | Compare setup cost and useful bytes against 0.2 at each hop count. Test session identifiers bound to the peer, path, key epoch and policy, expiry, revocation, replay and restart. Publish throughput, CPU and latency under equal loads. |
| 0.7 | [STREAM-001](../experiments/stream-001/README.md), [STREAM-002](../experiments/stream-002/README.md), [STREAM-003](../experiments/stream-003/README.md), [STREAM-004](../experiments/stream-004/README.md), [STREAM-005](../experiments/stream-005/README.md), [STREAM-006](../experiments/stream-006/README.md), [STREAM-007](../experiments/stream-007/README.md), [STREAM-008](../experiments/stream-008/README.md), [STREAM-009](../experiments/stream-009/README.md), [STREAM-010](../experiments/stream-010/README.md), [STREAM-011](../experiments/stream-011/README.md), [STREAM-012](../experiments/stream-012/README.md), [STREAM-013](../experiments/stream-013/README.md), [STREAM-014](../experiments/stream-014/README.md), [STREAM-015](../experiments/stream-015/README.md), [STREAM-016](../experiments/stream-016/README.md), [STREAM-017](../experiments/stream-017/README.md), [STREAM-018](../experiments/stream-018/README.md), [STREAM-019](../experiments/stream-019/README.md), [STREAM-020](../experiments/stream-020/README.md), [STREAM-021](../experiments/stream-021/README.md), [STREAM-022](../experiments/stream-022/README.md), [CONTENT-004](../experiments/content-004/README.md), streams and datagrams | Specify application API, sequencing, flow and congestion control, loss recovery, MTU handling and limits. Exercise reordering, duplication, congestion, interruption and resumption. Verify end-to-end contents. |
| 0.8 | BCP-N, starting with [BOOTSTRAP-001](../experiments/bootstrap-001/README.md) | Cold boot from documented public trust material, obtain and advance verified state over native links, discover peers, resolve names and deliver data. Audit all links and fail closed on stale or conflicting state. No hidden IP gateway, DNS, NTP or online vendor service. |
| 0.9 | [INTEROP-001](../experiments/interop-001/README.md), interoperability. [State reader exercise](../data/reader-exercise/publication-exercise.md) | At least two independently authored implementations and three independently administered networks. Exchange roles, rotate credentials and reproduce failures. Publish a compatibility matrix, deviations and raw evidence with secrets removed. |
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
   The [input exporter](../experiments/interop-001/README.md#pack-the-exercises-for-another-team)
   separates five public exercises and supplementary port, relay, receiver and sender
   checks from implementation code and completed answers.
   The [separate reviewer archive](../experiments/interop-001/README.md#pack-the-offline-comparisons-for-the-reviewer)
   binds all nine comparisons to the exact input ZIP and runs offline
   with the Python standard library. Keep it with the reviewer until the
   first submissions have been recorded.
   The separate [local queue exercise](../experiments/stream-018/README.md#external-exercise)
   checks how a single participant releases an item under its own clock.
   The [grouped transfer exercise](../experiments/stream-019/README.md#offline-kits)
   separates the reproducible implementation from the reviewer's
   arithmetic check. Running the supplied implementation tests portability.
   A vendor can run them without an account, access to the project lab, a
   Relcom-issued secret or a proprietary SDK.
3. Public procedures to bootstrap an independent registry and trust roots,
   exchange policies and join a willing peer under the same rules as Relcom.
   The [operator exercise](../experiments/bootstrap-007/README.md#three-offline-kits)
   supplies the first four-slot lab example with no pooled signing keys.
   The [separate signing exercise](../experiments/bootstrap-009/README.md#exercise-for-an-external-implementer)
   covers different signing subsets at successive heights.
   The [relay reader exercise](../experiments/bootstrap-010/README.md#portable-exercise-for-implementers)
   covers 176 signed-state and clock cases with separate developer and
   reviewer packages. Both readers belong to the same team.
   The [IXR2 exercise](../experiments/bootstrap-012/README.md#exercise-for-an-implementer)
   extends the reader to gaps, variable times and multiple queries.
   A same-team implementation written from the input kit matched all
   164 transcripts. An external implementation is still required.
   The [IXT3 manual](../experiments/bootstrap-013/reader.md) defines a
   single signed time estimate. Three internal readers agreed on 160 cases.
   [Separate kits](../experiments/bootstrap-013/README.md#manufacturer-exercise)
   let a reviewer compare submitted data without running the vendor's code.
   The [IXN4 exercise](../experiments/bootstrap-014/README.md#manufacturer-exercise)
   adds authentication of a checkpoint notice. Internal C, Go and Python
   readers agreed on 56 cases. A notice cannot grant permission.
   The [IXQ5 exercise](../experiments/bootstrap-015/README.md#exercise-for-a-manufacturer)
   covers the return request for missing state. Three internal readers
   agreed on 48 examples. Attempt budgets belong to the calling process.
   The [H4 exercise](../experiments/bootstrap-016/README.md#exercise-for-a-manufacturer)
   checks one relay key replacement against a trusted H3 and a separately
   provisioned pin. The three internal readers agreed on 48 examples.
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
