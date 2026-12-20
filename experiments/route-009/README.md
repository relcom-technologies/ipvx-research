# ROUTE-009 · Selecting the current session on a link

Candidate rule for implementers. A successful exchange installs one session for
one neighbour on one local port. An older reply must never replace that session
merely because its signature and expiry are still valid. No new wire fields are
required. Each link has two distinct pieces of state: the installed session and
one outstanding attempt. A router serializes the following operations per link.

| Local event | Required action |
| --- | --- |
| Open a port, including after process restart | Start with an empty attempt slot. |
| Send HELLO | Replace the slot with the expected CHALLENGE and the HELLO nonce. Keep the installed session. |
| Send CHALLENGE | Replace the slot with the expected CONFIRM and the session identifier of that challenge. Keep the installed session. |
| Suppress a transmission under the crossed-HELLO rule | Leave the slot and the installed session alone. |
| Receive a signed handshake reply | Check the ingress port, peer, expected reply kind and binding. A CHALLENGE echoes the HELLO nonce. A CONFIRM carries the challenged session identifier. An empty or different slot cannot authorize installation. |
| Install a session | Require the matching slot and all ordinary BCP admission checks. Commit the new session and retire its slot as one serialized operation. |
| Receive a superseded reply | Keep the current slot, installed session, routes and sequence floors. The ordinary input rate budget still applies. |

A timer may start another attempt under the existing retry policy. Starting it
does not establish agreement. The restarting initiator still needs a valid
return on the installed session before exporting routes under ROUTE-008.
This profile binds one neighbour to one port. A device with several links to the
same neighbour needs separate slots for the links. A failed transport send ends
the lab worker. An implementer with a retrying transport must serialize send
completion and the slot update or discard the failed attempt.

The [reference router](node9.py) applies the rule at verified handshake
admission. The [slot implementation](attempts.py) depends only on local state.
The [conformance vectors](vectors.json) use symbolic opaque bindings for one
device. Each step gives the operation, port, expected reply kind, binding and
expected result. Each case starts with two empty configured links. A successful
check leaves the slot intact; completion checks and retires it. The vectors
exercise the slot at the point where a reply's authenticity has been checked.
They do not assign validity to a wire frame or model transport delivery.

Run from the checkout root using the existing locked BCP test environment:

```sh
python3 -B -m unittest discover -s experiments/route-009 -v
```

## Evidence and scope

The Python router completed the five existing ROUTE-008 event-queue scenarios
with 42 routers and synthetic ports. Both endpoints made the four scheduled
route choices per trial and delivered the expected requests and receipts.
The Python and [Go](../interop-001/goreceiver/route_nine_test.go) checks from
this project agree on all 27 symbolic steps. Each tests local decisions against
the public expected outcomes.

A separate [offline reader](capture_replay.py) checks the original five
ROUTE-008 Ethernet captures and signed per-router logs. It processes handshake
events through the candidate at their recorded local times and checks that every
final link has the same installed session at both ends. The reader accounts
separately for frames delivered to the worker, frames refused under the existing
input policy, intentional ingress loss and frames arriving outside a worker's
lifetime. Other packet kinds do not enter this handshake-only replay. Per-case
counts are in [replay.json](replay.json). These are reused recordings under one
administration. The candidate's discard rule is covered by local conformance
tests. Delivery under arbitrary delay, reordering and sustained loss remains open.

```sh
python3 -B experiments/route-009/capture_replay.py
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -run '^TestRouteNineCurrentAttempt$' .)
```

A [mixed-process test](../interop-001/goreceiver/route_nine_mixed_test.go) then
connects the [Python participant](mixed_peer.py) to the existing Go STACK
participant over local pipes. Each active participant generates its own keys.
Both build the same synthetic registry from public registrations. The other
40 entries come from the retained fixture. Each test opens one link between
endpoint 1 and router 3. The four combinations cover each language in each
role and either side initiating the handshake.

| Endpoint | Router | Initiator | Required router observation |
| --- | --- | --- | --- |
| Go | Python | Go | Signed announcement from 1 present in the route cache |
| Go | Python | Python | Signed announcement from 1 present in the route cache |
| Python | Go | Go | CACHE_ROUTE for 1 and the session sequence floor at 1 |
| Python | Go | Python | CACHE_ROUTE for 1 and the session sequence floor at 1 |

Every run requires exactly HELLO, CHALLENGE and CONFIRM before the endpoint
sends the signed announcement. The peers compare the installed session IDs
and check the session used by the announcement. The bytes include Ethernet
headers. The carrier is a pipe and the clock is fixed. The Go receiver
stops at the route admission decision. No onward transmission is scheduled.
Both participants belong to the same project.

```sh
# Activate the locked Python test environment so python3 is available to Go.
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -tags stacklab -count=1 -run '^TestRouteNineMixedSession$' -v .)
```

## Transit through Go routers in the 42-node model

The original [mixed queue](mixed_mesh.py) assigns routers 3 and 8 to separate
in-memory states in one [Go process](../interop-001/goreceiver/route_nine_mesh_test.go).
The other 40 devices, including both endpoints, run in one Python process.
All 42 registrations are fresh. Only public registrations, local scheduling
events, frame bytes and test results cross the pipes. Each router checks
the incoming link and accepted session, extends signed route advertisements
using its own key and sends packets on the next link of the authorized path.
Go exports an admitted suffix when all required links are ready. It does
not keep a route table for originating traffic.

Use the same Python environment as above and Go 1.26.

```sh
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -tags stacklab -count=1 -run '^TestRouteNineMixedMesh$' -v .)
```

The [five schedules](../route-008/profile8.py) retain their original
restarts and ingress omissions. The Python queue supplies timer events.
The recorded Go implementation used microseconds for the ingress budget
and milliseconds for handshake age. The [updated Go timer](#go-reply-lifetime-in-microseconds)
uses microseconds for both. The absolute deadline matches Python.
The older STACK profile keeps its relative deadline. Each endpoint first records an expected refusal
before route discovery. The next three requests in each direction and their
receipts cross seven links each.

| Round | Route from 1 to 2 | Cost | Available paths |
| --- | --- | ---: | ---: |
| Before restart | 1, 3, 4, 7, 13, 19, 22, 2 | 7 | 12 |
| During restart | 1, 3, 4, 8, 14, 19, 22, 2 | 8 | 11 |
| After recovery | 1, 3, 4, 7, 13, 19, 22, 2 | 7 | 12 |

The reverse direction follows the reversed paths. In each scenario router 3
forwarded six requests and six receipts. Router 8 forwarded two requests and
two receipts during the middle round. Endpoint workers checked the recovered
plaintext and the corresponding receipt. The [public replay](../route-008/eight_protocol.py)
also checked the mixed run, including the signed route suffixes and the
unchanged packet body at every forwarding step.

Each mixed run is compared with a new all-Python run. The comparison keeps
all local events in order, including their simulated times, port numbers,
route choices and delivered content digests. It replaces frame hashes with
transmission ordinals and session IDs with first-seen ordinals. Frame records
keep the destination and source MACs, length, kind, session ordinal, sequence,
path, hop index and issue and expiry times when present. Fresh public keys,
nonces, signatures and ciphertext vary between runs. The comparison is made
after the mixed run has passed the protocol checks on its actual bytes.

On 2026-12-19, all five comparisons passed in three repetitions. Each set of
five mixed runs contained 5,452 frames, 11,721 local events and 30 completed
request and receipt exchanges. The [recorded results](mixed-results.json)
include SHA-256 of the compact JSON pair of frame records and local events
from `trace()`, and transmission counts for routers 3 and 8 in wire kind
order (HELLO, CHALLENGE, CONFIRM, ROUTE, DATA, RECEIPT). Tests require both
agreement with the new Python run and agreement with these recorded results.

The first test harness closed the child process at setup and failed to locate
the Python module under isolated startup. These launch errors were fixed
before collecting the results. Only Python routers restarted in the original
two-router Go placement. Keep this placement as the `transit` control.

## Active session replacement on Go

The same command now runs all five schedules in each of three placements.
In the two additional placements, the language of **every** router on
the 4–7–13–19 section changes between runs. This keeps both neighbours
of a restarting router in the other language. Both endpoints still run Python.

| Placement | Go routers | Python routers subject to restart | Go router subject to restart |
| --- | --- | --- | --- |
| `transit` | 3, 8 | 7, 13 | None |
| `go7` | 3, 7, 8, 19 | 13 | 7 |
| `go13` | 3, 4, 8, 13 | 7 | 13 |

The [Go link implementation](../interop-001/goreceiver/lab_route_nine.go)
keeps the active session separate from the pending transcript and
[33-byte slot](../interop-001/goreceiver/routeattempt/attempt.go). Its
ordinary verifier receives only the pending transcript of the ingress port.
A completed exchange retires the previous session and receive sequence floor
for that port and restarts the send counter. A recovering initiator waits
for a verified announcement on the installed session before exporting
routes. A responder that accepts a replacement sends a short, signed return
on the new session. An ordinary accepted route on that session can also
confirm the return path.

Python provides the queue clock, local timer events and the original
ingress omissions. Go selects which ports need HELLO, using the configured
degrees and node numbers for the crossed-HELLO preference. Each Go boot
builds a fresh volatile router from the public registrations and the
local identity, checking the saved checkpoint on restart. The two processes
remain alive. This models a restart without measuring power loss, process
termination, disk persistence or clock recovery.

The [recovery results](recovery-results.json) cover only the four additional
Go roles. A boot includes initial startup. An install includes the initial
session on each port and any replacement. A replacement counts only a change
from one installed session to another **within** a boot, including provisional
sessions. Direct counts the short signed ROUTE transmissions, even when the
test fixture omits an input. A transmitted return alone cannot establish
that the peer received it.

| Placement | Boots | Installs | Replacements | Direct transmissions |
| --- | ---: | ---: | ---: | ---: |
| `go7`, routers 7 and 19 | 13 | 39 | 8 | 5 |
| `go13`, routers 4 and 13 | 13 | 38 | 7 | 7 |
| Total over ten additional trials | 26 | 77 | 15 | 12 |

These counts matched the all-Python queue. In `both`, router 13 replaced
its active session twice without a reboot. Across all three placements
each complete set contained 90 successful request and receipt exchanges,
16,356 frames and 35,163 events. The fresh keys changed the frame bytes.
The normalized histories matched the original five digests in each placement.

Before and after every Go handshake event the test compares active session
records, send counters, receive floors, pending slots and transcripts, and
recovery flags on the other ports. It checks that an incomplete attempt
leaves the active session unchanged, a successful install clears the pending
state and no retired session or receive floor remains after any event.
The test requires all configured ports to be ready and idle at each clean
generation boundary. These checks complement the public replay. They
observe state inside this implementation.

The five schedules do not exercise arbitrary reordering or a late superseded
reply on the wire. The local vectors cover the slot rule. The Go transit
test does not measure a persistent routing cache, in-flight data loss during
handshake recovery or independent operators.

## Go router process replacement

The [procedure](process.md) was committed at
`d09f28d1839f7e4e824d2bedce1378d346ead974` before running the experiment.
The [process test](../interop-001/goreceiver/route_nine_process_test.go)
uses four separate Go routing processes per trial. Python still drives
the synthetic clock, transfers the frames and runs the other 38 devices.
The new `pair` placement includes both ends of link 7–13 in Go.

Each Go child saves only its two fresh private test keys and the public
checkpoint in a temporary 144-byte record. At the scheduled stop the
controller checks the last observation, kills the child without warning,
waits for SIGKILL confirmation and checks for unexpected output before
acknowledging the stop. On the next boot a different process opens the
record. Both derived public keys must match the initial registration.
The checkpoint must match the reconstructed registry. New volatile state
is checked before any frames arrive. The observer retains counts across
generations and never supplies them to a child.

With the BCP dependencies installed, run from the repository root on
Linux or macOS with Python 3.13 and Go 1.26.

```sh
cd experiments/interop-001/goreceiver
set -eu
out=$(mktemp -d)
lab=../../route-009
export GOTOOLCHAIN=local GOPROXY=off
go test -tags stacklab -count=1 -v -failfast -run '^TestRouteNine(Record|Processes)$' . > "$out/process.log" || { cat "$out/process.log"; exit 1; }
cat "$out/process.log"
python3 -I -S -B "$lab/process_results.py" "$out/process.log" > "$out/process.json"
cmp "$out/process.json" "$lab/process-results.json"
```

On 2026-12-19, the [per-trial observations](process-results.json)
matched across local runs on macOS ARM64. `clean` lists the nodes whose
last process exited successfully. `restored` lists the nodes with a
confirmed kill and a fresh process that forwarded two DATA and two
RECEIPT frames. The [summary check](process_results.py) requires all
15 trials. A separate local record test checks a valid round trip and
refusal of missing, short, oversized and wrong-mode records.

| Placement | Go nodes | Initial starts | Forced exits | Fresh starts | Clean exits | Completed exchanges |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `go7` | 3, 7, 8, 19 | 20 | 3 | 3 | 20 | 30 |
| `go13` | 3, 4, 8, 13 | 20 | 3 | 3 | 20 | 30 |
| `pair` | 3, 7, 8, 13 | 20 | 6 | 6 | 20 | 30 |
| One full set | | 60 | 12 | 12 | 60 | 90 |

Every placement matched the [five reference histories](mixed-results.json)
and a fresh Python run. In `pair/cross` both Go processes were confirmed
dead before either neighbour restarted. Across the five `pair` trials,
routers 7 and 13 recorded 16 boots, 41 installs, 9 changes of installed
sessions within a boot and 6 direct transmissions. Those counts exclude
routers 3 and 8. The 12 process replacements in a full set are a different
measurement from changes of sessions on live processes.

This tests termination of idle processes with working local storage.
It does not test a power cut during a write, an untrusted host, physical
port timing, arbitrary packet order or an independent supplier's code.

## Public router port v1

The [participation task](port-exercise.md) specifies how another author
can supply router 7, router 13 or both to the same 42-device queue. The
[procedure](port-method.md) was fixed at
`ab3e39132435515b4758c022b09dd9247ec5b6b7` before the first run. This
interface uses local JSON lines for testing. The frames on the simulated
links still follow BCP 0.2. The public port exchanges registrations,
events, frames and readiness decisions. It does not expose Go counters
or require the participant to use the project's internal state representation.

From the checkout root with the BCP dependencies active, use a new
directory distinct from the pending-slot exercise below.

```sh
lab=experiments/route-009
out=$(mktemp -d)
python3 -I -B "$lab/port_kit.py" "$out/material"
python3 -I -S -B -m zipfile -e "$out/material/review.zip" "$out/review"
export IPVX_PORT_REVIEW="$out/review/experiments/route-009"
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -count=1 -v -failfast -run '^TestRouteNinePublicPort$' .)
```

Give the developer only `exercise.zip` before the first revision. It
contains the procedure, registry, wire layout, parameters, public
checkpoint example and inventory. The example uses the public
ROUTE-008 cross roster. A separate Node.js calculation using only these
inputs reproduced its 80 bytes. This checks the example's encoding.

The [reviewer instructions](port-review.md) cover the second archive.
Its [queue and data reader](router_port.py) never start submitted code.
After freezing a first revision the participant connects its own controller
to the queue locally. The reviewer takes data files only. The command above
exercises this boundary with [our Go controller](../interop-001/goreceiver/route_nine_port_test.go).
It uses the trusted queue from the extracted reviewer. Each child is a
project Go process. All other nodes are Python. The queue checks the
application contents while the endpoint keys are live. After all workers
exit, another invocation reviews the 15 public files, including frame
signatures, session evidence, recorded decisions, route choices and
delivery metadata. The controller compares all resulting summaries and file digests
with the live observations. The reviewer checks that all 1,260 public
keys are distinct across the whole set.

### Observations on 2026-12-19

| Assigned nodes | Trials | Status observations | Verified process replacements | Clean final exits | Completed exchanges |
| --- | ---: | ---: | ---: | ---: | ---: |
| 7 | 5 | 144 | 3 | 5 | 30 |
| 13 | 5 | 136 | 3 | 5 | 30 |
| 7 and 13 | 5 | 280 | 6 | 10 | 30 |
| One full set | 15 | 560 | 12 | 20 | 90 |

The [per-trial results](port-results.json) retain the sample count and
SHA-256 of compact JSON readiness records in queue order. Each record
contains node, simulated microseconds, operation, peer, readiness and
sorted probes. The observer excludes omitted input and halt commands.
The 16,356 frames and 35,163 events matched the [reference traces](mixed-results.json).
The first unpacked run stopped when the host could not allocate a
temporary directory. A complete repeat with a dedicated temporary
directory matched the checkout. The final archive also passed the
whole-set review. The suite checks reject incomplete inputs, duplicate
frames, inconsistent assignments, changed readiness and reused public keys.

These OS exit counts come from our local controller. An external
participant's acknowledgement and evidence file cannot establish OS
process death, authorship, internal validation or a live physical link.
The next independent measurement needs an outside implementation.

## Specification-only JavaScript router

We tested whether the [exercise](port-exercise.md) supplies enough information
to implement the two transit roles. The [method](author-method.md) was
committed before the test. A separate assistant context received only the
original task as project input. It wrote a router, a controller and local
self-tests using the Node.js standard library. The author inferred that
the IPX fields contain the endpoint owners and the final frame and event
fields are counts. We froze the [first source](https://github.com/relcom-technologies/ipvx-research/tree/8bea01ec56e38d25692b5c49406bb5c2b7d710e5/experiments/route-009/router-js)
and [its inventory](author-sha256.txt) before connecting to the queue.
The two contexts shared a host and operator. The separation was procedural.
No independent manufacturer participated.

### First observations on 2026-12-19

Node.js 22.20.0, Go 1.26.4 and Python 3.13.1 on Darwin arm64. Every
scheduled run succeeded on the first revision. We started with node 7 in
`single`. In the first row the new controller supplied node 7, node 13
and then both. For the other rows [a local adapter](mixed_pair.py) sent
each worker its own boot inputs and events, with the checkpoint derived
from the public roster. It did not synthesize or translate BCP frames.
The other 40 or 41 nodes, including both endpoints, ran in Python.

| Transit placement | Trials | Readiness samples | Frames | Events | Replacements | Clean exits | Exchanges |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JavaScript, three assignments | 15 | 560 | 16,356 | 35,163 | 12 | 20 | 90 |
| JavaScript 7 and Go 13 | 5 | 280 | 5,452 | 11,721 | 6 | 10 | 30 |
| Go 7 and JavaScript 13 | 5 | 280 | 5,452 | 11,721 | 6 | 10 | 30 |

All 25 files passed the unchanged reviewer after process exit. The
[initial results](author-results.json) retain the original file digests,
normalized trace and readiness digests and local controller counts.
All 2,100 public keys were distinct. Each exchange counted one completed
request and its receipt. A retransmission does not add an exchange.

In the ten mixed trials the direct link carried 18 transmitted CONFIRMs
after restart. Six were omitted at ingress and 12 were accepted. The
first version of this additional counter incorrectly counted all 18 as
delivered. An `rx` entry at the queue can be followed by `loss` for the
same frame before the router sees it. The [correction](author-method.md#correction-to-the-extra-link-counter)
uses participant observations and dispositions as well. The original
reviewer already checked the loss events. The recordings did not change.

The following counts apply to each placement separately.

| Schedule | CONFIRM sent | CONFIRM omitted | CONFIRM accepted | ROUTE omitted |
| --- | ---: | ---: | ---: | ---: |
| single | 2 | 1 | 1 | 0 |
| passive | 2 | 1 | 1 | 0 |
| cross | 2 | 1 | 1 | 0 |
| answer | 1 | 0 | 1 | 1 |
| both | 2 | 0 | 2 | 2 |
| Total | 9 | 3 | 6 | 3 |

After ordinary replay, the additional check matched transmitted and
received frames, the initiating nonce, the challenge and confirmation
transcript and the session in each hop. Both directions carried one DATA
and one RECEIPT per trial after recovery, all on the last accepted
session. Omitting the final CONFIRM in a separate control test correctly
prevents counting the exchange. This measures ten runs over five schedules
on local pipes. It gives no general guarantee under different loss or
reordering.

### Changes after the first recording

Review against the Python rules found that the original JavaScript
version retired attempts and cached routes one microsecond too early at
the five-second boundary. It also accepted a broader range of route
lifetimes and direct returns than this exercise specifies. None of the
five schedules distinguished these cases. We aligned the checks, added
local tests at the deadline and one microsecond later, and covered the
first visible ordinary announcement with sequence 2 when the short
return is omitted. All 25 trials passed again with fresh keys.

The [implementation notes](port-notes.md) describe owner fields, policy
checks, counters, return scope and deadlines. The optional clarified
archive adds only these notes and updates the inventory. Both builds
use the same reviewer. The task used for the first trial stays unchanged.

### Preserving the v1 comparison

The first combined check with the NET-001-L branch at
`a0c2236da173102bd10d3f0233ed330139c7e971` passed the two Ethernet readers
but failed one of 34 Python tests. The historical queue reviewer
digest changed from `266ed839…` to `237015b9…` when its package picked
up the updated ROUTE-001 selector. The task bytes were unchanged.
The package now carries the [recorded selector](port-v1/select_path.py.txt)
from `a2f3ef71c138cedf5160f8c885d4ac3f1a825727` in the v1 queue
reviewer. The original digest checks passed again. All 34 Python tests, both
Ethernet readers and the replay of 25 prior comparison recordings with
150 exchanges passed in the combined copy. This snapshot is only for
the historical queue
exercise and its delay supplement. The Ethernet kit and active routing
code continue to use their checkout's selector.

### Repeating the comparison

Use the locked BCP environment, Node.js 22, Go 1.26 and a Unix host.
The commands below start only trusted project programs. The runner checks
the two original input archive digests before extraction. It records
fresh results in new directories, runs the data reviewer after exit and
removes temporary router storage. Keep the output directory private.

```sh
lab=experiments/route-009
out=$(mktemp -d)
export GOPROXY=off GOTOOLCHAIN=local
python3 -I -B "$lab/author_trial.py" javascript "$out/js"
python3 -I -B "$lab/author_trial.py" mixed "$out/mixed"
python3 -I -B "$lab/port_kit.py" --clarified "$out/clarified"
```

To review the first recordings supplied separately to the operator,
use the following command on the trusted checkout. This requires only
Python and the locked BCP dependencies. It accepts exactly the original
`first-trials.zip` with SHA-256
`5df4e7a10abc602bd4dd55b5a9c22de8e3db0587943ea9ba1266d4f778017c66`.
The reviewer reads the 25 public data files. Exit counts come exclusively
from the controller. An outside implementation should use the
[public procedure](port-review.md) and its own recordings.

```sh
python3 -I -B experiments/route-009/author_trial.py review-first first-trials.zip
```

## Delayed CHALLENGE and CONFIRM

The [delay experiment](late-method.md) measures arrival after another
attempt starts. The public five-schedule exercise retains its original
omissions. The [separate queue](late_queue.py) moves one scheduled
delivery to a later time and preserves its frame bytes, ports and queue
sequence. Both participants receive their normal timer and input events.
The controller does not manufacture an extra frame or discard a response.

### Initial mismatch and correction

In four first trials the normal traffic used the second attempt's session
after a late reply. When Go was the recipient it reported `AUTH_FAILED`
for either type of genuine older response. JavaScript and Python reported
`superseded`. We kept the initial evidence digests and recorded a
[revised hypothesis](late-method.md#first-observation-and-revised-hypothesis)
before changing the Go receiver.

The [Go lab router](../interop-001/goreceiver/lab_route_nine.go) now
checks the signature, link and identity, clock, registry and policy before
classifying a nonmatching attempt. Only the matching path can install
a session and it still performs the full ordinary checks. Eight [Go
controls](../interop-001/goreceiver/route_nine_late_test.go) cover both
reply types, a pending or installed successor, and valid or invalid
signatures. They check port state, receive floors, counts, readiness,
probes and the one-credit charge. Invalid signatures still fail.

### Measurements on 2026-12-19

Use three restart patterns (single, passive, cross), two types of delayed
reply and three arrival phases. Each of the resulting 18 schedules runs
with JavaScript at 7 and Go at 13, then with the assignments reversed.
The remaining 40 nodes use Python. The queue delivers the first reply
once, within its five-second lifetime. The second HELLO leaves after
3.2 seconds. All times are simulated.

| Arrival of the earlier reply | Trials | Superseded | Completed exchanges |
| --- | ---: | ---: | ---: |
| While waiting for the second reply | 12 | 12 | 72 |
| After the short return on the second session | 12 | 12 | 72 |
| Between two post-restart exchanges | 12 | 12 | 72 |
| Total | 36 | 36 | 216 |

The [results](late-results.json) retain the normalized histories and
original file digests. The 36 recordings had 39,210 transmitted frames,
84,336 events, 2,070 readiness samples and 3,024 distinct public keys.
The local controller observed 48 forced process replacements and 72
clean final exits. A fresh repetition matched all normalized results.

The [reviewer](late_review.py) validates the earlier reply at its actual
arrival on a disposable BCP state copy. It charges the ordinary input
budget and keeps the selected attempt and session on the main replay.
The second attempt supplied the session on the short return and on
all four subsequent DATA and RECEIPT transfers across the link per
trial. Both ends agreed on each affected link at completion. In the 12
forwarding cases, traffic in both directions used the same session before
and after the delayed input. The reviewer also compares every normalized
event and frame with a new Python run. The two original Go refusals fail
this test on disposition, even though they preserved the session.

These are results from one operator using local processes and modeled
links. They cover one delayed frame per trial. They cannot establish
correctness under arbitrary delays, repeated reordering, concurrent
topology changes or sustained loss.

### Reproduction and external participation

With Python 3.13 and the locked BCP environment, Node.js 22, Go 1.26 and
a Unix host, run the following from the repository root.

```sh
lab=experiments/route-009
out=$(mktemp -d)
export GOTOOLCHAIN=local GOPROXY=off
python3 -I -B "$lab/late_trials.py" "$out/runs"
python3 -I -B "$lab/late_kit.py" "$out/packages"
```

The [developer task](late-exercise.md) adds DELAY.md to the clarified
exercise. Supply only exercise.zip until the first implementation is
frozen. The [trusted reviewer](late-review.md) adds the delay queue,
the reader and the fixed results to review.zip. Test a new pair of
routers in one placement with the following command after extracting
the trusted reviewer. Only the 18 data files are needed from a participant.

```sh
python3 -I -B experiments/route-009/late_review.py --placement /path/to/one-placement
```

The report must cover 108 exchanges, 18 superseded replies and 1,512
distinct public keys. OS exits need an independent controller record.
For the original project recordings supplied separately to the operator,
use `late_review.py /path/to/both-placements --recorded` to also require
the exact 36 original digests. Fresh trials must use fresh keys.

## Delayed replies on isolated Ethernet

After the [queue trials](late-method.md) we repeated the pending and
installed cases on Linux ARM64 with the Python candidate. The
[procedure](ethernet-method.md) was fixed at
`58c42622baa3395a412c1f2397c5ab65b82a2da0` before capture.
The [receiver fixture](ethernet.py) and [launcher](capture.sh) ran at
`29db3d1d7a29d5165f8f47b88a68b4b701235c82`. Each container had
42 routing children, 52 private Ethernet pairs without IP and a real
monotonic clock. Python 3.12.16 and cryptography 50.0.2 ran in the
image. No external service supplied keys, time, policy or forwarding.

Each row below covers both reply types and both phases. All 12 delayed
replies were authentic. Each was presented once and classified as
superseded. Each trial made one recovery retry on link 7–13. The short
return ROUTE on the second session arrived by 23.746 s from the common
origin. Both ends of every link agreed at the end of replay. After
recovery all four DATA and RECEIPT hops across 7–13 used the second
session, including traffic in both directions. No rollback was observed.

| Restarted routers | Trials | Ethernet frames | Delay at receiver (ms) | Completed exchanges |
| --- | ---: | ---: | ---: | ---: |
| 7 | 4 | 4,354 | 3,191.300–3,204.620 | 24 |
| 13 | 4 | 4,354 | 3,188.504–3,210.212 | 24 |
| 7 and 13 | 4 | 4,362 | 3,196.537–3,209.770 | 24 |

The [results](ethernet-results.json) cover 1,008 distinct public keys,
16 child replacements reported by the watchdogs, 13,070 frames and
72 exchanges. The two endpoints also made 24 expected refusals before
discovery. Request to receipt took 13.573–45.777 ms. Each restarted
child obtained the last required return proof 3.606215–3.620963 s
after its own new boot. The 6.5 s wait before restarting is separate.
The `all_retries` field includes 43 discovery retries and the one
recovery retry per trial. No kernel drops or intentional input loss
were recorded. While children were absent, their watchdogs discarded
48 ROUTE frames in total. Eight stale advertisements were rejected and
16 suffixes were held during recovery.

### Reviewing the evidence

Each [trial tar](ethernet/) holds a PCAP, a roster, 42 signed node
histories and a supervisor report. The tap supplies the bytes. PCAP
timestamps reuse the signed receiver clock after `recvfrom`. Delay is
the interval from that rx event to presentation at resume. The
`decision_us` interval ends at the logged disposition and includes
scheduling overhead. Neither measures propagation on a physical link.

The [reader](audit9.py) checks identities, signatures, tap order, link
counters, deadlines, both attempts and the final data path. A
[public replay](nine_protocol.py) checks ordinary admission on disposable
copies at arrival and presentation. It charges the receiving worker's
control budget once at presentation. The [candidate replay](capture_replay.py)
also checks current attempts, retirement and agreement on all 52 links.
Endpoint plaintext digests are signed claims compared to the scheduled
messages. The reviewer has no decryption keys.

Use the locked BCP Python environment from the repository root. Read
one archived trial or all twelve. The full report should match byte for
byte. Use a new directory for new trials. Fresh keys change the hashes.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
python3 -I -B "$lab/audit9.py" "$lab/ethernet" cross-confirm-installed
python3 -I -B "$lab/audit9.py" "$lab/ethernet" > "$out/replay.json"
cmp "$out/replay.json" "$lab/ethernet-results.json"
```

For a new series first build the [disposable lab image](../route-003/README.md)
and retain its full local ID in `image`. Keep the container isolated.
Preserve partial output on failure and stop before another trial.

```sh
mkdir "$out/fresh"
for mode in single passive cross; do
  for reply in challenge confirm; do
    for phase in pending installed; do
      case_name="$mode-$reply-$phase"
      bash "$lab/capture.sh" "$image" "$out/fresh" "$case_name"
      python3 -I -B "$lab/audit9.py" "$out/fresh" "$case_name"
    done
  done
done
python3 -I -B "$lab/audit9.py" "$out/fresh" > "$out/fresh.json"
```

### Device exercise from Ethernet

The supplier gets only `exercise.zip`. The [reviewer](ethernet-review.md)
gets a separate archive with a comparator and source ranges. The format
is the same as the [earlier device exercise](#device-exercise-and-c99-interface).
The new input has 6,310 operations including 12 refusals. Each refusal
must leave all four slots unchanged.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
export GOPROXY=off GOTOOLCHAIN=local
python3 -I -B "$lab/ethernet_kit.py" "$out/material"
python3 -I -S -B -m zipfile -e "$out/material/exercise.zip" "$out/task"
python3 -I -S -B -m zipfile -e "$out/material/review.zip" "$out/review"
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/attempt.c" "$lab/answer.c" -o "$out/answer"
"$out/answer" < "$out/task/task.bin" > "$out/c.bin"
(cd experiments/interop-001/goreceiver && go run ./routeattempt/cmd/answer < "$out/task/task.bin" > "$out/go.bin")
cmp "$out/c.bin" "$out/go.bin"
python3 -I -S -B "$out/review/check.py" "$out/go.bin"
```

The Python replay, native C99 and Go produced byte-identical answers.
The same compiled C source on emulated ARMv7-M, RV32 and AArch64 matched
every operation using the [CPU procedure](#repeating-the-cpu-checks) with
this task and review pair. The [record](ethernet-device.json) identifies
the package, code and response digests. Only local slot functions ran
on those CPUs. The Ethernet trials used one Python implementation under
one administration. Physical devices, separate operators, arbitrary
delivery schedules and a manufacturer implementation remain open.

## Go and Python on isolated Ethernet

One Go transit process replaced Python at node 7 in twelve trials,
then at node 13 in twelve more. Each trial ran 41 Python routers and
one Go router on the same 52 private Linux Ethernet pairs. Both
implementations sent and received delayed replies. No wire field
changed. The [method](mixed-ethernet-method.md) was fixed at
`f2164db0dd19147b89b201686248fdd8012d1710` before capture.
The [worker](../interop-001/goreceiver/route_nine_ethernet_linux_test.go),
[watchdog adapter](mixed_ethernet.py), [build](mixed-build.sh) and
[launcher](mixed-capture.sh) ran from
`8b73c9e1fa18176d08912de44e3db07709bac72d`.

| Go position | Trials | Frames | Receiver delay (ms) | Late replies rejected by Go | Exchanges |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 12 | 13,070 | 3195.558–3209.839 | 6 | 72 |
| 13 | 12 | 13,070 | 3183.005–3213.698 | 6 | 72 |

The [index](mixed-ethernet-results.json) binds the [24 recordings](mixed-ethernet/)
and 2,016 fresh public keys. Across 26,140 frames the endpoints completed
144 exchanges and made 48 expected initial refusals. Request to receipt
took 12.827–62.103 ms. Each trial had one recovery retry on 7–13.
Both ends agreed on all 52 final sessions in every replay. All 24 delayed
replies were authenticated and classified as superseded, twelve on each
implementation. All 96 final DATA and RECEIPT hops across 7–13 used the
second session. There were no intentional losses or kernel drops. The
watchdogs separately accounted for 96 advertisements during downtime.

Watchdog histories show 32 child replacements, 16 of them at the Go
position. The last required return reached a restarted child
3.592486–3.629406 s after its new boot. The Go worker signed
40 generation receipts. Recounting its transmissions and transitions
gave 94 local installations, including 14 replacements within a generation,
and 12 locally transmitted short return advertisements.

One additional capture of go7/single-challenge-installed was incomplete.
Several workers reported an event bound and the output writer ran out
of space. The [retained prefix](incomplete/go7-single-challenge-installed.tar.part)
is a rejection control outside the series. The [incident record](mixed-ethernet-first.md)
describes the recovery and repeat. The completed repeat used the same
binary and image. No session conclusion is drawn from the failed capture.

### Reproduce the offline check

Use Python 3.13 with the dependencies in bcp/requirements.lock and
Go 1.26. Run from the checkout root. The [artifact builder](mixed_kit.py)
generates three separate packages with SHA-256 inventories. Give the
[exercise](mixed-ethernet-exercise.md) alone to the implementer first.
It includes the prior wire and registry rules, a checkpoint example and
the local Linux worker contract. It contains no implementation or trial
answers. After freezing their source, an operator can use the separate
[lab instructions](mixed-ethernet-lab.md) on their own equipment. Give
the [reviewer](mixed-ethernet-review.md) only recordings, digests and
sanitized notes. Never ask a reviewer to run a submitted executable.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
digest=f4e9d180ff135067019eaab7d58ce3081731a33a4a63eefacee259cbd5d8abe6
export GOPROXY=off GOTOOLCHAIN=local
python3 -I -B "$lab/mixed_kit.py" "$out/material"
python3 -I -S -B -m zipfile -e "$out/material/review.zip" "$out/review"
python3 -I -B "$out/review/$lab/mixed_review.py" "$lab/mixed-ethernet" "$digest" > "$out/replay.json"
cmp "$out/replay.json" "$lab/mixed-ethernet-results.json"
export IPVX_NINE_RECORDINGS="$out/inner"
python3 -I -B "$out/review/$lab/mixed_export.py" "$lab/mixed-ethernet" "$out/replay.json" "$IPVX_NINE_RECORDINGS"
(cd experiments/interop-001/goreceiver && go test -tags stacklab,replay9 -count=1 -v -run '^TestRouteNineEthernetReplay$' .)
```

The [Python reader](mixed_review.py) checks the observations against
the all-Python controls and [recounts the worker events](mixed_observations.py)
from signed histories and wire bytes. A signed receipt binds the segment
from boot to halt or finish. The watchdog's downtime log is outside that
segment. The [exporter](mixed_export.py) checks both archive digests
against the locally recomputed result before passing only the original
45 inner files per case to the
[Go reader](../interop-001/goreceiver/route_nine_capture_test.go).
The [second check](mixed-crosscheck.md) was designed while capture was
in progress. Its development run covered the first placement. Its full
run checks both placements without the Python decisions or generation
receipts. The conditional replay9 source stays out of the lab binary.

### Recreate this project's lab

For a fresh experiment with the project worker, run the following in
Bash from the checkout root in a disposable ARM64 lab. Then use the
[recording loop](mixed-ethernet-lab.md#capture) with the resulting
variables. Use the new digest and recordings in the Python review.
Fresh identities and clock readings will change the result bytes.
Only replay the published data when comparing with the retained index.

```bash
set -euo pipefail
out=$(mktemp -d)
bash experiments/route-009/mixed-build.sh "$out"
image=$(cat "$out/image.txt")
digest=$(cat "$out/executable.sha256")
```

The recorded Go 1.26.4 binary was reproduced byte for byte with the
same toolchain after adding the offline Go reader. The original image
ID was `sha256:b9fc9f650fcd47b40d6f0d25c82f222cb71aae10f45e629482940809e090f48f`.
The Alpine package set can change on subsequent builds. The lab and
reviewer packages also contain shared code from their checkout, including
the route selector. Retain the source revision with their hashes.

The watchdog and worker share a synthetic test identity. Signatures
support data consistency checks. They do not prove which process ran,
which executable was loaded or how the OS terminated it. The Go reader
shares protocol code with the project worker. The recorded Go worker measured handshake age in
elapsed milliseconds. These trials cannot establish microsecond expiry
behaviour, arbitrary network reordering, hardware timing, implementation
by an outside manufacturer or agreement between independent operators.

## Device exercise and C99 interface

Give another team only `exercise.zip`. Its [standalone instructions](device-exercise.md)
define the input and answer layouts, all transitions and the four-port limit
for the exercise. The [review archive](device-review.md) contains the expected
answer, per-capture provenance and a data-only comparator. Both work offline.
To generate the two archives from the checkout, activate the existing BCP
Python environment and run the following from the repository root.

```sh
lab=experiments/route-009
out=$(mktemp -d)
python3 -I -B "$lab/device_kit.py" "$out/material"
python3 -I -S -B -m zipfile -e "$out/material/exercise.zip" "$out/task"
python3 -I -S -B -m zipfile -e "$out/material/review.zip" "$out/review"
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/answer.c" "$lab/attempt.c" -o "$out/answer"
"$out/answer" < "$out/task/task.bin" > "$out/answer.bin"
python3 -I -S -B "$out/review/check.py" "$out/answer.bin"
```

The [Go adapter](../interop-001/goreceiver/routeattempt/cmd/answer/main.go)
uses the same slot code as the Go transit routers. With the directories
from the commands above, compare the two host answers from the checkout root.

```sh
(cd experiments/interop-001/goreceiver && GOPROXY=off go run ./routeattempt/cmd/answer) < "$out/task/task.bin" > "$out/go.bin"
python3 -I -S -B "$out/review/check.py" "$out/go.bin"
cmp "$out/answer.bin" "$out/go.bin"
```

The two host answers matched byte for byte across all 2,662 operations.
The slot size excludes pending transcripts, installed sessions, sequence
floors and memory used by the runtime. Both adapters share the test task
and project authorship. An external implementation is still required.

[attempt.h](attempt.h) and [attempt.c](attempt.c) implement the slot operations
in freestanding C99. Callers allocate one 33-byte slot per configured link,
initialize it to zero and serialize it with session installation. On successful
HELLO transmission, store the initiator nonce for CHALLENGE. On CHALLENGE
transmission, store the session ID for CONFIRM. Both bindings are copied.
The [WIRE-001 decoder](../wire-001/README.md) exposes the nonce through
`ipvx_initiator_nonce` and the session through `view.session`. For an incoming
reply, identify the link, verify authenticity and require a matching slot.
Retire the slot only on successful admission. The host adapters illustrate
these operations. Authentication, installed sessions, clocks, replay floors,
the stack and packet buffers require their own resources.

The [device results](device-results.json) cover 2,662 operations on 2026-12-19.
The first 39 rows include the symbolic examples, resets, a full-width binding
comparison and reassignment. The remaining 2,623 calls were recorded during
handshake replay over the five saved captures. Several calls can belong to
one message. The host C answer and each emulated answer matched the Python
decisions and every resulting slot, including 11 refusals. The host decoder
also read all 275 complete transmitted HELLO, CHALLENGE, CONFIRM triples,
reusing one frame buffer. This includes three CONFIRM frames later omitted at
protocol ingress. It checks the correspondence of bytes in the original frames.

| Target | Slot bytes per link | Object text bytes | Undefined symbols in attempt.o |
| --- | ---: | ---: | --- |
| armv7m-none-eabi | 33 | 706 | none |
| riscv32-none-elf | 33 | 440 | none |
| aarch64-none-elf | 33 | 520 | none |

### Repeating the CPU checks

Use a Clang installation with all three targets on PATH. The table uses
`llvm-size` on each relocatable attempt object, with the flags in
[device_cpu.py](device_cpu.py). The runner links that object and invokes
the four slot functions on each emulated CPU. Python handles the task
format, selects the port, supplies arguments and reads back memory. Only
the slot functions run on emulated CPUs. Physical devices, the Ethernet
driver and signature verification require separate measurements.

```sh
python3 -m venv "$out/cpu-env"
"$out/cpu-env/bin/python" -m pip install unicorn==2.1.4 pyelftools==0.32 ziglang==0.14.1
"$out/cpu-env/bin/python" -I -B "$lab/device_cpu.py" "$out/task" "$out/cpu"
for file in "$out/cpu/"*.bin; do
  python3 -I -S -B "$out/review/check.py" "$file"
done
```

The first sandboxed emulator invocation exited with status 132 before
producing any answer. A fresh run outside that sandbox completed all three
targets. The cause of the first exit is unconfirmed.

## Two-port session exercise

A device can now process both ports from complete Ethernet bytes.
The [standalone contract](link-exercise.md) specifies how to handle
local events after the enclosing stack checks their origin and policy.
The [C99 interface](link.h) retains 248 bytes across calls on the
three measured targets. Applications must serialize calls and supply
authenticated inputs, one successful-send event per committed send,
and the correct boot mode. A refusal leaves both ports unchanged.

The [procedure](link-method.md) projects 82 device histories from the
41 retained loss and delay trials. The [observations](link-observations.md)
distinguish the 3,989 recorded events from 51 rows for separate controls.
Native C, Go, Rust and the same C on three emulated CPUs matched every
decision and state byte. See [measurements and digests](link-results.json)
and the [review instructions](link-review.md). All participants used
one operator.

### Recreate the two-port task

Use the repository root with the BCP dependencies, Python 3.13,
a C99 compiler, Rust 1.96 and Go 1.26. The [exporter](link_kit.py) verifies the
original evidence before producing the archives. Give only
`exercise.zip` to an implementer. Keep the matching `review.zip`
and the first answer. A reviewer needs only Python 3.10 or later
with the standard library. The following commands include this
project's implementations for a local control run.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
export GOPROXY=off GOTOOLCHAIN=local
python3 -B -m unittest discover -s "$lab" -p test_links.py -v
python3 -I -B "$lab/link_kit.py" "$out/material"
python3 -I -S -B -m zipfile -e "$out/material/exercise.zip" "$out/task"
python3 -I -S -B -m zipfile -e "$out/material/review.zip" "$out/review"
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/link.c" "$lab/link_answer.c" "$lab/attempt.c" experiments/wire-001/ipvx.c -o "$out/answer"
"$out/answer" < "$out/task/task.bin" > "$out/c.bin"
export IPVX_LINKS_TASK="$out/task/task.bin" IPVX_LINKS_ANSWER="$out/go.bin"
(cd experiments/interop-001/goreceiver && go test -tags stacklab,links9 -run '^TestRouteNineDeviceLinks$' -count=1 -v .)
cmp "$out/c.bin" "$out/go.bin"
rustc --edition 2021 -D warnings "$lab/link_answer.rs" -o "$out/rust"
"$out/rust" < "$out/task/task.bin" > "$out/rust.bin"
cmp "$out/c.bin" "$out/rust.bin"
python3 -I -S -B "$out/review/check.py" "$out/go.bin"
python3 -I -B "$lab/link_examples.py" "$out/examples.zip"
```

The optional [examples archive](link-examples.md) lets a reviewer
compile C and Rust offline outside the repository. Distribute this
source only after the specification-only comparison.

With the same emulator dependencies as in [the CPU checks](#repeating-the-cpu-checks)
and a Clang that targets all three architectures, create the CPU
environment under the new output directory and run the [two-port harness](link_cpu.py).

```sh
python3 -m venv "$out/cpu-env"
"$out/cpu-env/bin/python" -m pip install unicorn==2.1.4 pyelftools==0.32 ziglang==0.14.1
"$out/cpu-env/bin/python" -I -B "$lab/link_cpu.py" "$out/task" "$out/cpu"
for file in "$out/cpu/"*.bin; do
  python3 -I -S -B "$out/review/check.py" "$file"
done
```

## Public verification of both ports

The [signed local task](checked-exercise.md) adds each trial's public
registration keys and the local processing time of every event. A
supplier can now check the origin of delayed and superseded frames
before making a device decision. The [procedure](checked-method.md)
requires verification from one local history at a time. Each device
starts fresh. The replay observer keeps the public handshake records
through a recovery to check earlier traffic, even when the device
has correctly discarded that session. A signed CHALLENGE can establish
the transcript for this check even if a CONFIRM was missed.

### Observations on 2026-12-19

On macOS ARM64, Python 3.13.1 and Go 1.26.4 checked each local frame
against the synthetic registry and clock. The [Python observer](link_verify.py)
executed 10,113 successful Ed25519 signature verifications, including
the route suffixes, source and link signatures. This counts local checks
of the same frame at both ends where applicable. It excludes the separate
verification of signed histories. The [Go reader](../interop-001/goreceiver/route_nine_checked_test.go)
reconstructed each registry from the registration table. Both used the
project's existing BCP checks in their respective languages.

| Input | Local events |
| --- | ---: |
| Initial and recovery boots | 136 |
| HELLO | 447 |
| CHALLENGE | 380 |
| CONFIRM | 341 |
| ROUTE | 1,373 |
| DATA | 656 |
| RECEIPT | 656 |
| Total | 3,989 |

All 3,853 frame presentations passed the public evidence checks.
The 36 delayed replies still returned decision 2 because they no longer
matched the outstanding attempt. Another 26 inputs returned decision 3
because the session did not match the installed one. Go matched all
3,989 answer rows in the first comparison. The exporter reproduced
the earlier device input and answer digests including the copied
controls before releasing only the observed prefix with a new identifier.
See the [counts and digests](checked-results.json).

On separate local copies, both readers refused a changed signature and
an inconsistent ingress port. Python exercised all six frame kinds for
the signature check. The Go control checked an incoming HELLO, then
accepted the unchanged one. The final adapter also recomputed the task
identifier. A different expected identifier stopped it before output.
The original results and supplier task stayed unchanged.

### Recreate the signed local task

From the repository root with the BCP dependencies, Python 3.13 and
Go 1.26 installed, run the following. Give the implementer only
`exercise.zip` and the exercise identifier in the results. Keep the
[review](checked-review.md) and first answer separate.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
export GOPROXY=off GOTOOLCHAIN=local
python3 -B -m unittest discover -s "$lab" -p test_checked.py -v
python3 -I -B "$lab/checked_kit.py" "$out/material"
python3 -I -S -B -m zipfile -e "$out/material/exercise.zip" "$out/task"
python3 -I -S -B -m zipfile -e "$out/material/review.zip" "$out/review"
export IPVX_CHECKED_TASK="$out/task/task.bin" IPVX_CHECKED_ANSWER="$out/go.bin"
IPVX_CHECKED_ID=$(python3 -I -S -c 'import json,sys; print(json.load(open(sys.argv[1]))["exercise"])' "$lab/checked-results.json")
export IPVX_CHECKED_ID
(cd experiments/interop-001/goreceiver && go vet -tags stacklab,links9,checked9 ./... && go test -tags stacklab,links9,checked9 -count=1 -v -run '^TestRouteNineCheckedLinks$' .)
python3 -I -S -B "$out/review/check.py" "$out/go.bin"
```

The registration view is synthetic and fixed. These are retained local
observations under one operator. Neither matching answers nor signature
counts establish how an external implementation works. Device CPU and
memory measurements above exclude this verification layer. Independent
operators, real-time resource budgets and live authorization changes
remain separate requirements.

### Additional reader and supplier handoff

The [Linux setup failures and first JS result](checked-observations.md)
identify the original source and the interpretation of two ambiguities.
The [delivery builder](checked_delivery.py) wraps the unchanged exercise
with [English](checked-guide-en.md) and [Russian](checked-guide-ru.md)
notes. The separate [reviewer guide](checked-guide-review.md) explains
the CSV of 62 refusals. Send a participant only the supplier package.

After the signed task commands above, use Node 22 and a fresh output
directory for the project comparison. Do not execute code returned by
a participant. Only the project's reviewed source runs here.

```sh
mkdir "$out/js"
cp "$lab/checked_supplier.mjs" "$out/js/supplier.mjs"
(cd "$out/js" && node supplier.mjs > first.json)
cmp "$out/go.bin" "$out/js/answer.bin"
cmp "$lab/checked-supplier.json" "$out/js/first.json"
python3 -I -S -B "$out/review/check.py" "$out/js/answer.bin"
python3 -I -B "$lab/checked_delivery.py" "$out/material" "$out/delivery"
```

## Signed C observer and paired edits

The [procedure](evidence-method.md) adds a public verification boundary
to the [C two-port controller](link.h). The [host compiler](evidence_fixture.py)
pins the exact exercise and validates the fixed policy. It rebuilds the
checkpoint using both public keys per node. The [observer](evidence.h)
receives a static local view of the policy, checkpoint and signing keys.
It depends on this trusted provisioning step and serialized input.
A caller has to supply its own trusted registration path for live use.

The [C code](evidence.c) checks identity, direction, time, policy, message
bindings and signatures before requesting a device decision. It keeps
up to 16 HELLO and 16 CHALLENGE proofs per port and history, refusing
overflow. The observed peaks were five and three. These bounds apply to
offline histories. The observer retains public proofs across resets to
check late frames. The controller clears both ports on each boot.
A verified but obsolete frame can still receive decision 2 or 3.

The host and each emulated CPU matched all 3,989 recorded decisions
and both port states. Each run checked 10,113 signatures and used 3,345
SHA-256 calls. The [host controls](test_evidence.c) accepted both replies
at exactly 5,000,000 microseconds from their respective predecessors and
rejected them one microsecond later. They also checked two consecutive
recovery boots, capacity and failed public checks. This C comparison
preceded the separate change to the Go timer.

| Emulated target | Linked code bytes | Constant bytes | Observed stack write span in bytes |
| --- | ---: | ---: | ---: |
| ARMv7-M | 17,232 | 100 | 1,936 |
| RV32 | 11,172 | 84 | 1,872 |
| AArch64 | 16,664 | 204 | 2,132 |

The [measurements](evidence-results.json) include 10,632 bytes per
observer, including 248 for the device and 10,376 for both proof tables.
The read-only policy and public registry take 4,761 and 1,488 bytes.
Stack writes were measured using a fill pattern in a 32 KiB reserve.
They give no guaranteed stack bound. Linked code includes the harness
entry and callbacks. The [CPU harness](evidence_cpu.py) delegates
Ed25519 and SHA-256 to a host provider. These sizes exclude that provider,
input and output buffers, host preparation and answer collection.
A physical implementation must budget those separately.

### Manufacturer supplement

After the original [signed task](#public-verification-of-both-ports)
and its first answer, give a developer the separate edits archive with
[English](evidence-edits-en.md) and [Russian](evidence-edits-ru.md)
instructions. It contains offsets and digests for every frame and
no implementation or original answers. The [paired procedure](evidence-pairs.md)
includes a broadcast exception for 230 outbound HELLO frames.
The C and Python observers each refused all 7,706 changed copies.
The native C result after these refusals matched every original answer
byte. See the [first counter mismatch and corrected measurements](evidence-observations.md).
Keep the [optional C example](evidence-example.md) separate until the
developer has submitted the independent work. All current implementations
were evaluated under one operator.

Run from the checkout root in the existing BCP environment with Bash,
a C99 compiler, pkg-config and OpenSSL libcrypto. Use a fresh directory.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
python3 -IB "$lab/checked_kit.py" "$out/material"
python3 -ISB -m zipfile -e "$out/material/exercise.zip" "$out/task"
python3 -ISB -m zipfile -e "$out/material/review.zip" "$out/review"
bash "$lab/evidence_run.sh" "$out"
cmp "$out/c.bin" "$out/review/expected.bin"
python3 -ISB "$out/review/check.py" "$out/retry.bin"
python3 -IB "$lab/evidence_cross.py" "$out/task" > "$out/python.json"
python3 -ISB "$lab/evidence_check.py" "$out"
python3 -IB "$lab/evidence_kit.py" "$out/task" "$out/supplement"
```

The example instructions include optional CPU replay. The project CI
runs the native builds and compares the original C answer with Go and
the reviewer. The Python cross-check uses the project registry view.

## Go reply lifetime in microseconds

For each port, remember the local monotonic time T when the current
HELLO or CHALLENGE is queued for sending. The relevant predecessor for a
CHALLENGE is that HELLO, and for a CONFIRM it is that CHALLENGE.
A new attempt starts its own clock. Receiving a frame or retrying a
check never extends it. Validate the signature, binding, peer, absolute
expiry and registry separately. A reply still needs the matching slot.

The [active Go router](../interop-001/goreceiver/lab_route_nine.go)
now compares the original microseconds before installing a session.
The shared STACK builder retains its millisecond check. An authenticated
reply beyond five seconds is outside the attempt. It produces
`superseded`, no code and no frame. Charge one control credit. Preserve
both ports including any installed session, pending reply, sequence
floors and original start time. A new send can replace the pending slot.
A bad signature still produces `reject` with `AUTH_FAILED` in this
experiment. No new wire values are required.

### Boundary cases for implementers

Run each row with a fresh registration set. Test both reply kinds at
T = 2,000,000 plus each of 0, 1, 500 and 999 microseconds. Use the
7 to 13 link. Node 7 sends HELLO at T for CHALLENGE tests, at T − 100
for CONFIRM tests. Node 13 answers 100 microseconds later. In CONFIRM
tests node 7 processes that answer at T + 100. Present the reply being
tested at the specified age after T. Keep ordinary expiry in the future.

| Age in microseconds | Expected action on a valid matching reply | Cases passed |
| ---: | --- | ---: |
| 4,999,999 | Install and retire the slot | 8 |
| 5,000,000 | Install and retire the slot | 8 |
| 5,000,001 | Preserve state, superseded | 8 |
| 5,001,000 | Preserve state, superseded | 8 |

These are simulated event times. In the [Go tests](../interop-001/goreceiver/route_nine_clock_test.go),
each of the 16 elapsed cases first checks a copy with an invalid signature.
A separate replacement case retains the old session and a pending attempt
on a second port. A fresh attempt then completes at exactly five seconds,
replaces the session once and receives its return announcement. The initial
run and three repetitions passed. The [procedure](deadline-method.md)
retains the initial expectation and the correction to use the existing
port disposition before running the comparisons.

```sh
cd experiments/interop-001/goreceiver
export GOPROXY=off GOTOOLCHAIN=local
go vet -tags stacklab,clock9 ./...
go test -tags stacklab,clock9 -count=1 -v -run '^TestRouteNineReplyClock' .
```

### Worker provenance

The original 24 mixed Ethernet trials used the earlier timer. Go 1.26.4
on macOS ARM64 reproduced the old Linux ARM64 executable from
`319b54db8413c85e69c3f3e11f2861c88261906f` with SHA-256
`f4e9d180ff135067019eaab7d58ce3081731a33a4a63eefacee259cbd5d8abe6`.
The build from `1edf9b7b09e846e7b6d9ad09a0df435caa1b028f`
produced `b77fb4f814a03cfc049dc0b5c7b81f3acd9fdde1cd4fcef1ee10d026c630cb3a`.
The second digest establishes a build only. Only the original digest
applies to the retained Ethernet recordings. The timer starts at the
queue event. Physical transmission time and hardware timing remain
unmeasured. Use either full revision in the following command at the
repository root to reproduce the respective executable without Docker.

```sh
set -eu
rev=319b54db8413c85e69c3f3e11f2861c88261906f
out=$(mktemp -d)
git archive "$rev" experiments/name-001 experiments/interop-001/goreceiver | tar -xf - -C "$out"
cd "$out/experiments/interop-001/goreceiver"
export GOPROXY=off GOTOOLCHAIN=local GOOS=linux GOARCH=arm64 CGO_ENABLED=0
go version
go test -tags stacklab -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -c -o "$out/nine" .
shasum -a 256 "$out/nine"
```

## Verification inside the device image

[Procedure for WebAssembly](portable-method.md) · [CPU procedure](portable-cpu-method.md) ·
[WebAssembly measurements](portable-results.json) · [CPU measurements](portable-cpu-results.json) ·
[Build observations](portable-observations.md)

The [C adapter](portable.c) links the existing two-port observer and
wire reader with a [Zig 0.14.1 provider](portable.zig). The same image
constructs each registry checkpoint and checks SHA-256 and Ed25519
using the Zig standard library. The earlier CPU exercise delegated
those operations to the host. This version has no host callbacks.
The loader checks the digest and identifier of the whole signed
exercise and supplies 42 key pairs per section, then one record at
a time. The [build step](portable_policy.py) uses the pinned public
configuration to generate the active policy and registry template.
Global key uniqueness across sections relies on the task pin.

All four targets returned the same 3,989 original rows including both
port states. Each processed 82 local histories in order, 136 boots and
3,853 signed frames, with 10,113 successful signature checks and 3,345
frame digests. These are the same retained records replayed on each
target. The counts do not represent additional Ethernet trials.

### WebAssembly controls

The import-free module occupies 198,760 bytes on disk in the first
local build. The fixed 256 KiB linear memory includes a 128 KiB stack
reserve, the policy, observer, registry, verification workspace and
buffers. The module file, Node runtime and host buffers are outside
this budget. A separate clean build and an extracted source package
produced identical module bytes on the same host.

The [controls](portable_controls.mjs) checked provisioning, reset,
non-overlapping buffers, the memory cap and both reply deadlines. On a
separate pass the [loader](portable_run.mjs) inserted two altered
copies before each original frame. The module refused all 3,853
signature changes, 3,623 port changes and 230 source changes without
altering the observer or the answer buffer. Both completed files
passed the original reviewer separately.

### Freestanding CPU replay

The [loader](portable_cpu.py) calls locally built ARMv7-M, RV32 and
AArch64 images in Unicorn 2.1.4. The first section matched the 97-row
reviewer prefix on each target before the full runs. Rebuilding the
extracted example also reproduced the loaded image digests and
first-section results. The table gives bytes in the original full runs.

| Target | Code | Read-only data | Static writable data | Observed stack write span |
| --- | ---: | ---: | ---: | ---: |
| armv7m-none-eabi | 239,340 | 48,492 | 16,668 | 11,256 |
| riscv32-none-elf | 385,380 | 46,232 | 16,672 | 11,060 |
| aarch64-none-elf | 148,804 | 54,512 | 16,684 | 9,512 |

The write span records the deepest changed byte in a prefilled 128 KiB
stack. It is a lower bound. Read-only data includes any loaded unwind
tables. The sizes exclude section gaps, the emulator, loader and
unloaded ELF metadata. These builds do not include startup firmware,
network drivers or a live source of registration state. CPU timings,
physical RAM limits and independent operation remain open.

### Reproduce from source

Keep the [supplier task and reviewer](#public-verification-of-both-ports)
separate. After recording a supplier's first answer, build the optional
example at the repository root and follow [START.md](portable-example.md)
in the extracted directory. The archive has an explicit source allowlist,
a compiler lock and file hashes. It carries no tasks, answers or binaries.

```sh
out=$(mktemp -d)
python3 -IB experiments/route-009/portable_kit.py "$out/ipvx-route-009-portable.zip"
python3 -ISB -m zipfile -e "$out/ipvx-route-009-portable.zip" "$out/example"
(cd "$out/example" && shasum -a 256 -c SHA256SUMS.txt)
```

The example ZIP SHA-256 at
`0fcc286404705c1e2363762c9bb062c336835be6` is
`eb01348d4d753d0c63b17dfe67d3b1592edc7269381404ffffc54a433f3e1ab9`.
Reusing the sources tests one implementation under one operator.
The package changes no wire rules, admission rights or release status.

## Active two-port WebAssembly router

[Queue procedure](active-method.md) · [Clock procedure and first stop](active-clock.md) ·
[First omissions](active-results.json) · [First delays](active-delay-results.json) ·
[Corrected series](active-repeat.json)

A worker now takes a timer or an incoming frame on the
[public port](port-exercise.md). The [C router](active.c) checks
ingress, controls the two sessions and decides whether and where to send.
The [frame builder](active_frames.c) constructs HELLO, CHALLENGE,
CONFIRM, immediate and extended ROUTE, DATA and RECEIPT. The guest
signs with [Zig's Ed25519 implementation](active.zig), checks the
candidate with the existing observer and commits the send before it
leaves the instance. It preserves the immutable packet bytes. No
decryption or chain access is required at the relay.

The [host](router-js/active_router.mjs) supplies entropy, isolated
test identities, a public roster, clock events and local pipes. It
compares the checkpoint independently. The [worker](router-js/worker.mjs)
stores the two test keys and checkpoint for restart in a temporary
directory. Each new process checks these values and starts with empty
ports. The host can access linear memory. Use only disposable test keys
and trusted locally built modules. Clearing the transfer slot gives
no assurance of erasure of host or process copies.

### Results on 2026-12-19

Node.js 22.20.0, Go 1.26.4, Python 3.13.1 and Zig 0.14.1 on macOS
ARM64. Both builds passed the same 69 schedules with fresh keys.
The table reports one complete series on the corrected build. All
other 40 devices used Python. The three placements are WebAssembly
at both 7 and 13, WebAssembly at 7 with Go at 13, and the reverse.

| Cases | Trials | Frames sent | Events | Samples | Process replacements | Clean exits | Completed exchanges |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Five omission schedules per placement | 15 | 16,356 | 35,163 | 840 | 18 | 30 | 90 |
| Eighteen delays per placement | 54 | 58,815 | 126,504 | 3,105 | 72 | 108 | 324 |
| Total | 69 | 75,171 | 161,667 | 3,945 | 90 | 138 | 414 |

One exchange includes a request and its receipt. On link 7–13, per
placement across five omission cases, nine confirmations were sent
after restart, three were omitted and six were accepted. Three ROUTE
frames were omitted separately. The reviewer correlated the four
subsequent transit packets in each case with the latest completed
exchange of handshake messages.

In all 54 delay cases a genuine older reply was reported as
`superseded`. WebAssembly was the designated receiver in 36 and Go
in 18. The two sides finished with matching sessions. The reviewer
checked readiness, probes, post-restart traffic and the complete
normalized history against the Python baseline. The controller
observed the OS exits separately. The two measured series used 11,592
distinct public keys in total. Both sets of records remain available
by digest. These are separate repeats of the same schedules under
one operator.

### Exact reply lifetime

The first active image stopped on the 16 elapsed and 16 signature
controls outside the queue schedules. It used the observer's terminal
reporting rule. The original observation and byte digest are retained
in the [clock record](active-clock.md). The corrected image keeps the
active port usable and leaves the offline reader's rules unchanged.
It checks the fixed absolute expiry separately from the local deadline.

The [direct controls](router-js/active_clock.mjs) on the corrected
image observed 16 timely installations, 16 `superseded` results,
16 `AUTH_FAILED` results and zero terminal stops. Each refusal charged
one control credit and left the observed readiness, pending status
and probe set unchanged. The same receiver then completed a fresh
handshake. After each of the 16 on-time replies and 32 retries a signed
sequence-one announcement on the selected session returned `hold`.
That decision requires a valid session on this port. The other port
was intentionally empty. These checks do not compare all internal
memory. The active clock and credit balance advance on a refusal.
An authenticated, in-time but superseded attempt can still supply
public evidence to the observer.

### Reproduce the active series

Use the [compiler setup](portable-example.md#preparation), Node.js 22,
Go 1.26, Python 3.13 and the locked BCP environment. Start at the
repository root. The signed exercise supplies the pinned static
policy only. The queue creates fresh registrations and live local
events for every run. Do not execute supplier binaries or replace the
module with an untrusted file.

```sh
set -eu
umask 077
ulimit -c 0
out=$(mktemp -d)
lab=experiments/route-009
export GOPROXY=off GOTOOLCHAIN=local
python3 -IB "$lab/checked_kit.py" "$out/material"
python3 -ISB -m zipfile -e "$out/material/exercise.zip" "$out/task"
bash "$lab/active_build.sh" "$out/task" "$out/active"
wasm="$out/active/router.wasm"
node "$lab/router-js/active_clock.mjs" "$out/task" "$wasm" > "$out/clock.json"
python3 -IB "$lab/active_trial.py" "$wasm" "$out/normal"
python3 -IB "$lab/active_delays.py" "$wasm" "$out/delays"
python3 -ISB "$lab/active_check.py" "$wasm" "$out/clock.json" "$out/normal" "$out/delays"
```

The corrected module from
`3b470bff8c477411f19764a0e06d370bdd931298` was 243,684 bytes on disk with SHA-256
`e8d0e9b793ff814c2b2aca5e70bf3fb80f3d0f031106e5678d58533118aad43b`.
Its linear memory limit was 256 KiB including 128 KiB reserved for
the stack. The first image was 242,564 bytes. Neither image imports
host functions. Both use a fixed two-port path, static policy, a
200-second test session horizon and bounded history storage for up
to 16 HELLO and 16 session proofs per port. They support the specified
schedules only. A stale ROUTE without a surviving transcript can
receive a refusal after peer and outer signature checks. It cannot
establish a route. No general path ranking, physical resource limit,
long-running operation or independent implementation is established.

## Two-port capacity and supplier exercise

The [capacity procedure](active-window.md) first used the active image
with 16 HELLO and 16 session records per port. It stopped on the 17th
HELLO on one port in [all four cases](active-window-first.json). In
the crossed case this included four sent and twelve received HELLOs.
The stop was a storage limit. It does not show that an older session
was installed.

The [active device](active.c) now keeps two tables shared across its
ports, each with 326 entries. Up to 63 ticks per port and 200 admitted
incoming HELLOs fit the 200-second simulated horizon. The second bound
assumes one CHALLENGE per HELLO. Entries retain both original times,
port, orientation, nonces and session ID. The [builder](active_frames.c)
reconstructs the fixed transcript. The original signed observer receives
the matching history for its checks. The link still controls which
session can be used. No records are evicted before the guest restarts.
The passive exercise retains its original layout and limits.

On 2026-12-19 the [first completed run](active-window-repeat.json)
used a 246,305-byte module with SHA-256
`0807f8141cb648c75f820dded1a4491e176e4dbd9bf7d5968423e733d25a1034`.
It still had no imports, 256 KiB of linear memory and 128 KiB reserved
for the stack within that total. The [component driver](router-js/active_window.mjs)
then compared two WebAssembly routers, both placements alongside
JavaScript and two JavaScript routers. All four placements matched
at every [normalized event](active-window-results.json). The table
gives counts per placement. The clock uses simulated microseconds.

| Case | Events | Observed behaviour |
| --- | ---: | --- |
| Discovery | 134 | After 63 probes, two earlier replies were superseded and the last exchange completed. |
| Pending replacement | 809 | A signed announcement delayed for 20 seconds was admitted on the original session. Two older confirmations were superseded before replacement. |
| All renewals | 1,400 | 200 installations, 199 short returns and 200 ordinary announcements admitted. |
| Crossed discovery | 732 | 126 local probes and 200 peer HELLOs filled the first table. An early additional HELLO received the spacing refusal. |

The full HELLO table was exercised. A single guest used at most 200
of the 326 CHALLENGE slots. The 3,075 component events per placement
use in-memory reboots with the second link empty. They establish no
general uptime, arbitrary input capacity, disk recovery or physical
memory requirement. A [separate repeat of the 42-node queue](active-window-queue.json)
with Go, Python and WebAssembly matched all 69 original schedules,
414 exchanges, 90 process replacements and 138 clean exits. All 54
late replies were superseded. The 48 clock controls also matched.

### For a manufacturer

Give the implementing team only `exercise.zip` from the
[exporter](window_kit.py). It contains a [task](window-exercise.md),
the original port and clarifications, schemas, static registry and
public checkpoint example. A team can implement the four schedules
in its own language, offline. Freeze the first four files and source
revision before using [the separate comparison](window-review.md).
The [reviewer](window_review.py) checks file contents by digest
without running supplier code. A match establishes agreement of
submitted answers only. Neither package grants a licence or admission.

A separate internal agent read the initial exercise alone and wrote a
[Python implementation](window_supplier.py). All four outputs matched
byte for byte on its first run. After making the spacing and hold
rules explicit, the same source and both other implementations
reproduced those answers. The agent and reference implementations
share one operator. This Python example handles the self-generated
component cases with assertions enabled. It is not a full router.

From the repository root with the BCP Python environment, build
both archives. Compare a static directory of four answer files
using only Python's standard library in the second step.

```sh
set -eu
umask 077
out=$(mktemp -d)
lab=experiments/route-009
python3 -IB "$lab/window_kit.py" "$out/window"
python3 -ISB -m zipfile -e "$out/window/exercise.zip" "$out/component-task"
python3 -ISB -m zipfile -e "$out/window/review.zip" "$out/comparison"
python3 -ISB "$out/comparison/window_review.py" /path/to/answers
```

Archive SHA-256 values for the clarified task and its comparison
package are `1eeeaae4f18ed11e5d5803b075d44706014fc9b44bf732f8996abb88579f014e`
and `e85075fe79e106c4d8f5469c0bf53ecd467ae32f869be178d89fc8ab9f755463`
respectively. The first exercise hash and the frozen Python source
hash are recorded in [the procedure](active-window.md).

To reproduce the local examples after freezing answers, use the
same extracted folders and set `wasm` to the freshly built local
module from [the active series](#reproduce-the-active-series).
Use the normal interpreter with the pinned BCP dependencies.
Do not run third-party executables.

```sh
ulimit -c 0
node "$lab/router-js/active_window.mjs" "$out/component-task" "$wasm" "$out/answers"
python3 -ISB "$out/comparison/window_review.py" "$out/answers"
mkdir "$out/reader"
cp "$lab/window_supplier.py" "$out/reader/reader.py"
python3 -IB "$out/reader/reader.py"
python3 -ISB "$out/comparison/window_review.py" "$out/reader/answers"
for name in discovery pending renew crossed; do
  cmp "$out/answers/$name.json" "$out/reader/answers/$name.json"
done
```

## In-flight delivery during session renewal

Suppose a packet has already left router 7 for 13. While it waits,
4–7 and 13–19 both change sessions. Can 13 send the same encrypted
packet over the new session and still deliver its receipt? The
[procedure](transit-method.md) tests both directions on one fixed
path, using fresh synthetic keys and two continuously running
routers. It alternates delays of DATA and RECEIPT. The centre
keeps one session and sends 120 sequenced frames in each direction.

All nine ordered pairs of WebAssembly, JavaScript and Go passed
both schedules in the [first series](transit-first.json) and
the [repeat](transit-repeat.json). The table shows one trial.

| Observation | Steady | Renew |
| --- | ---: | ---: |
| Completed requests and matching phase-two receipts | 96 | 96 |
| Ethernet transmissions | 1,701 | 1,893 |
| Sessions established across seven links | 7 | 55 |
| Delayed DATA spanning changes on both outer links | 0 of 24 | 24 of 24 |
| Delayed RECEIPT spanning changes on both outer links | 0 of 24 | 24 of 24 |
| Separately delayed CHALLENGE replies | 0 | 48 |
| Clean router exits | 2 | 2 |

The [queue](transit_queue.py) checked all plaintext at its endpoints.
Across 36 trials it completed 3,456 exchanges. The [controller](transit_trial.py)
checked readiness, pending state and process exits. The separate
[public replay](transit_review.py) verified signatures, both outer
transitions, central continuity and immutable encrypted bytes against
the published schedule. The [series check](transit_verify.py)
also rejected twelve changed copies per series. The initial
series summary check stopped before reading frames due to a source
revision field. The procedure records that correction.

### Reproduce the transit exercise

Give the manufacturer only the [task](transit-exercise.md) first.
After the source is frozen use the separate [queue and review
instructions](transit-guide.md). The task contains no controller,
router program or completed trial. No Relcom services or accounts
are needed. The reviewer consumes data only. Keep all packages
local under the project's existing rights statement.

Start with the toolchain and local `wasm` build described in
[the active series](#reproduce-the-active-series). Use an empty
`out` directory and the same `lab` variable. The first line alone
builds the three archives. Run the remaining commands only with
trusted local project builds.

```sh
python3 -IB "$lab/transit_kit.py" "$out/transit-kit"
python3 -ISB -m zipfile -e "$out/transit-kit/exercise.zip" "$out/transit-task"
python3 -ISB -m zipfile -e "$out/transit-kit/review.zip" "$out/transit-review"
python3 -IB "$lab/transit_trial.py" "$out/transit-task" "$wasm" "$out/repeat"
python3 -IB "$out/transit-review/$lab/transit_verify.py" repeat "$out/repeat"
```

Archive SHA-256 values at `91fe6b87bc3459bb0c12115a7def11a6810f1c70`

| Archive | SHA-256 |
| --- | --- |
| exercise.zip | `c05439cd2bed81526830610ced13eac6f27b93779f61e72929f1d5472c1685e6` |
| queue.zip | `849a5a16f5fdd3f4236d68ebd8f0e6b9a87aabf42f20caed8b1f9c453dbd2056` |
| review.zip | `6e311fd90e7ba43f3152157c0eae80a3d9cfb81f674fa92f488266942bd43ea0` |

The eight active nodes share one operator and one computer.
The other 34 registrations contribute to the checkpoint only.
Renewal is a fixture input. This exercise preserves central frame
order and does not measure loss, failover, arbitrary reordering,
physical hardware or independent implementations.

## Four routers on two disjoint paths

Can the same router build take a position on either path? Can an
endpoint finish its object if a relay stops after a send? The new
[procedure](placement-method.md) enumerates eligible positions from
the public registry and separates the initial trial from two changes
of implementation. One [guest build](placement_build.sh) derives a
table for all 24 two-port nodes from the fixed signed-task policy.
The [generator](placement_source.py) checks the three earlier source
hashes and the six placement expressions before creating a temporary
translation unit. The original active guest still serves its earlier
exercise. The [Node.js host](router-js/placements.mjs) derives its
ports from the registry. Go receives wiring at startup.

Use twelve seven-hop paths in six primary and six backup positions.
Each of the [36 disjoint pairs](placements.json) shares only the
endpoints. Four routers run in separate processes, two on each path.
The queue runs the other eight relays and both endpoints. All 42
registrations contribute to the checkpoint. Each trial uses new
test keys. Wire format, controller clocks and local registry policy
are the same across the three implementations.

### Observations on 2026-12-19

For each path pair run three cases, then rotate WebAssembly, JavaScript
and Go so every position sees every implementation on the same inputs.
The [first series](path-first.json) and [rotations](path-rotations.json)
agree across 324 trials. Every path pair and assignment completed the
1,664-byte object, verified every block and checked all receipts.
The table reports totals per case across all three assignments.

| Case | Trials | Completed logical exchanges | SIGKILL exits | Duplicate DATA deliveries | Repeat application writes |
| --- | ---: | ---: | ---: | ---: | ---: |
| No outage | 108 | 972 | 0 | 0 | 0 |
| Missed DATA | 108 | 972 | 108 | 0 | 0 |
| Missed RECEIPT | 108 | 972 | 108 | 108 | 0 |

Each trial includes one exchange in the opposite direction and
eight blocks from the selected origin. After a stop both endpoint
links stayed up. The one-second receipt deadline triggered a single
retry using the [existing flow](../route-004/retry.py). The queue
provides no failure indication to the selector. Each endpoint checks
its local journal. The [controller](path_trial.py) observed 216 forced
exits and 1,080 clean exits. The [public reader](path_review.py)
checked 65,124 sends, including the final signature on each omitted
delivery. The [series comparison](path_verify.py) checked 27,216
distinct public keys. It refused 24 modified recording copies.

### Return after the timer

In the two rotations the sender still chose the backup one microsecond
before the end of the two-second hold. At the exact deadline it chose
the original path in all 144 stop cases, while the relay was still
down. These were local selections only. The original announcement
remained eligible in the five-second cache.

The [continuation](return_trial.py) then actually sent the next block
on two path pairs in opposite directions and all three rotations.
The [18 results](return-first.json) cover 186 additional completed
exchanges. Each column below describes six trials.

| Observation | Timer only | Wait for a newer announcement | Transient loss and refresh |
| --- | --- | --- | --- |
| First missing delivery | Stopped process | Stopped process | One queue omission |
| First send after hold | Original path, omitted again | Backup, delivered | Backup, delivered |
| Next action | Retry on backup after one second | No retry | New announcement, then next block on primary |
| Choice after the original routes expired | No route | No route | Primary |

The [candidate](fresh_return.py) keeps the minimum hold. If normal
selection would reuse the failed path, require an admitted route on
that session with the same node sequence and edges. Its destination
must have signed a strictly later issue time than on its successful
backup receipt. Otherwise use ordinary disjoint selection. The
filter can delay reuse when times are coarse or clocks change. A
newer signed timestamp cannot prove bidirectional reachability.
ROUTE-004 and the wire protocol are unchanged. This is a local
experiment, outside the supplier assignment and pending review.

### Repeat the two-path exercise

First give the supplier only the [exercise](path-exercise.md). After
the supplier freezes source and build instructions, use the separate
[queue and review tools](path-tools.md). The reader consumes data
without launching a participant. Never execute submitted code.
Keep the first results and local exit records. The project examples
below use trusted local builds with the [compiler setup](portable-example.md#preparation),
Python 3.13 and the locked BCP environment, Go 1.26 and Node.js 22.
Start at the repository root.

```sh
set -eu
umask 077
ulimit -c 0
out=$(mktemp -d)
lab=experiments/route-009
export GOPROXY=off GOTOOLCHAIN=local
python3 -IB "$lab/path_kit.py" "$out/kit"
python3 -ISB -m zipfile -e "$out/kit/exercise.zip" "$out/task"
python3 -ISB -m zipfile -e "$out/kit/review.zip" "$out/reader"
python3 -IB "$lab/check_inventory.py" "$PWD" "$out/task" "$lab/placements.json"
python3 -IB "$lab/checked_kit.py" "$out/material"
python3 -ISB -m zipfile -e "$out/material/exercise.zip" "$out/signed"
bash "$lab/placement_build.sh" "$out/signed" "$out/guest"
for r in 0 1 2; do
  python3 -IB "$lab/path_trial.py" "$out/task" "$out/guest/router.wasm" "$out/trials-$r" "$r"
  python3 -IB "$out/reader/$lab/path_verify.py" "$r" "$out/trials-$r"
done
python3 -IB "$lab/return_trial.py" "$out/task" "$out/guest/router.wasm" "$out/after"
python3 -IB "$out/reader/$lab/return_verify.py" repeat "$out/after"
```

[Kit generator](path_kit.py) at `d2499542301b3a6544124daae5c52f7066e2e60d`.
Keep the source revision with the SHA-256 values because the tools
include the ROUTE-001 selector from their checkout.

| Archive | SHA-256 |
| --- | --- |
| exercise.zip | `cd7f120f4b0784cfb8b97280e1f5cc7bc23513c561851b4b9848d59eeda588e2` |
| queue.zip | `723a3bf1c66061159e2d46707c48893dc55ca869844062e20f51fde7443fab99` |
| review.zip | `aeaa89acda86767827a6678f9239c3996a5b2fff6071be24f9c9cb4cbe7bd970` |

The previous transit exercise retains its original bytes. Its tools now
share channel, packet and replay helpers with this experiment. Use the
earlier pinned revision for the original queue and reviewer hashes.
Both exercises use synthetic clocks and one operator. Neither establishes
physical convergence time, independent implementation, a live registry,
multi-site operation or completion of the 1.0 acceptance transfer.

## Restarting a router on the primary path

A short interruption without restarting a device leaves the original
links intact. The [rejoin procedure](rejoin-method.md) instead stops
a real child process after a send, waits for it to exit, then boots a
new child in the same private test directory. Both endpoints retain
their first hops. The restarted router keeps its own test registration
and checkpoint and establishes new sessions on both ports. No other
device restarts. The sender of the main object uses the experimental
[FreshReturn](fresh_return.py) rule. No registry writes are involved.

### Supplying one implementation

First distribute **only exercise.zip**. Use the
[restart instructions](rejoin-exercise.md) with the original
[path assignment](path-exercise.md). Supply one build for the four
positions. Freeze the revision, build and initial observations before
comparing with project implementations. Each of the 48 cases has an
independent set of test keys. Use the separate
[queue and review instructions](rejoin-tools.md) after the initial
build. The [queue](rejoin_queue.py) exchanges JSON lines and does not
run a supplier executable. Review only the supplier's public files.

The [single-file reader](rejoin_review.py) checks 14 paired sessions
before and after recovery. Exactly two must change. The other twelve
must stay paired and unchanged. Two authenticated short announcements
confirm the local links. These messages do not refresh either endpoint's
route. The [series reader](rejoin_series.py) checks the complete
inventory and distinct public keys. Private material, executables and
the project controller summary are outside the supplier submission.

### Observations on 2026-12-19

Go, JavaScript and WebAssembly each ran in all four roles. The same
48 schedules were used in three mixed rotations and three single-build
series. All 24 central positions forwarded traffic. Only the twelve
positions on the preferred routes were restarted. Each run used 14
active participants within the static 42-device fixture. The remaining
eight active relays and both endpoints ran inside the Python queue.

| Series | Trials | Process replacements | Completed exchanges | Ethernet sends | Recorded bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Three mixed rotations](rejoin-first.json) | 144 | 144 | 2,016 | 42,552 | 51,455,664 |
| [WebAssembly only](rejoin-single.json) | 48 | 48 | 672 | 14,184 | 17,151,888 |
| JavaScript only | 48 | 48 | 672 | 14,184 | 17,151,888 |
| Go only | 48 | 48 | 672 | 14,184 | 17,151,888 |

In all 288 trials the sender used the backup before and just after
local link recovery. When a new full announcement reached the origin
at 6 seconds, block 10 used the primary at 6.125 seconds. With renewal
at 6.75 seconds, that block used the backup. In all 144 late cases a
local check at 6,500,001 microseconds found no authorized path at either
endpoint. No message was sent at that check. After renewal, the final
two exchanges used the primary in opposite directions in all trials.

Each endpoint verified its object, 2,496 bytes in the main direction
and 416 bytes in reverse.
The 144 repeated deliveries after missed receipts led to no second
write. The controller observed 288 SIGKILL exits, 1,152 clean exits
and a distinct replacement process with matching public registration
for every stop. Across all six sets the reader found 24,192 distinct
public keys. Each DATA loss case sent 352,108 bytes. Each RECEIPT
loss case sent 362,554. Count the Ethernet header and each send once
per hop, including the omitted receive. No preamble or FCS was recorded.

The captures cannot establish process replacement, local path queries,
plaintext or authorship. Local times are synthetic. One team operated
all implementations on a single computer. Physical reboot, independently
administered sites, live authorization changes and the release transfer
remain open. Neither BCP nor ROUTE-004 was changed.

### Reproduce the rejoin comparison

Use the [compiler and environment setup](portable-example.md#preparation)
from the earlier exercise. Start at the repository root with Python
3.13 and the locked BCP dependencies, Go 1.26, Node.js 22 and Zig 0.14.1.
Use trusted local builds only. The first two commands after setup
produce the public signed-task material used by the placement build.

```sh
set -eu
umask 077
ulimit -c 0
out=$(mktemp -d)
lab=experiments/route-009
export GOPROXY=off GOTOOLCHAIN=local
python3 -IB "$lab/checked_kit.py" "$out/material"
python3 -ISB -m zipfile -e "$out/material/exercise.zip" "$out/signed"
bash "$lab/placement_build.sh" "$out/signed" "$out/guest"
python3 -IB "$lab/rejoin_kit.py" "$out/kit"
python3 -ISB -m zipfile -e "$out/kit/exercise.zip" "$out/task"
python3 -ISB -m zipfile -e "$out/kit/review.zip" "$out/reader"
python3 -IB "$lab/rejoin_trial.py" "$out/task" "$out/guest/router.wasm" "$out/mixed"
python3 -IB "$lab/rejoin_trial.py" "$out/task" "$out/guest/router.wasm" "$out/singles" singles
python3 -IB "$out/reader/$lab/rejoin_series.py" compare "$out/mixed" "$out/singles" > "$out/report.json"
python3 -ISB "$lab/rejoin_match.py" repeat "$out/mixed" "$out/singles" "$out/report.json"
python3 -ISB "$lab/rejoin_order.py" "$out/task" "$out/mixed" "$out/singles"
```

The [assignment-only prediction](rejoin-order.md) matched the order
and timing of every send in all six sets. A separate assistant context
had to infer several ordering choices at equal times. The
[clarified task](rejoin-exercise.md#order-at-equal-timestamps) at
`ddf787153aed7a7193dbc411ef445039a039f387` makes them explicit.
**For a new supplier use exercise.zip with SHA-256**
`8e61bfcbe1e505021db2e79e6398793254d31e5347d0ec9456d1316c65b8f212`.
The queue and reader below are unchanged. The earlier exercise digest
identifies the material given to the prediction author.

The [kit builder](rejoin_kit.py) at
`31d59c14959319c9125256a2951c8c303ff003cd` produced the following
SHA-256 values. Record the revision with the digests because the
queue and reviewer include the selector from that source tree.

| Archive | SHA-256 |
| --- | --- |
| exercise.zip | `1be7b9fd22667821068d4219bf763dd4076dfff4435d9436aba801f08b8395ae` |
| queue.zip | `993ba2899372561cd783d088f321df51c99a2dc93707e8bebcb9b72156815abc` |
| review.zip | `3d1975b3b729425f7034b24eb41843e35977210e8a249f5f10d4bd11a5194415` |

The [project controller](rejoin_trial.py) verifies the new process,
fresh boot, registration, probes and exits. The [comparison](rejoin_match.py)
checks normalized results and the identities of the six manifests and
four local summaries. Use `original` for the pinned first captures
and `repeat` for new runs. The [coverage tests](test_rejoin.py)
also check the task boundaries and readiness transitions.

## A block offered while both routes are unavailable

The [outbox](gap.py) holds one unsent block in memory. An application
using this candidate must serialize it with the flow, route cache,
state, journal and link view. Call `offer` once with an immutable
32-byte message ID, 208 bytes of content, monotonic microseconds and an
absolute start deadline no more than 250,000 µs away. Call `wake` on
the deadline and on changes of routes, state or clock trust. Supply
the current first hops, trusted time and clock status on every call.
Only a returned `Start` authorizes an immediate send under the same
lock. Handle its receipt and any retry through the existing flow.

An occupied slot rejects another offer. No route means wait only if
the endpoint and connection remain current. A cancellation removes an
unsent offer. A rejected wake or deadline at or before dispatch consumes
it. This experiment drops work on **any** snapshot change, including an
unrelated advance. Never restore the old offer on a new permission.
The application must decide whether to make a new request. An in-flight
request and the previous retry policy are outside this cancellation API.

In the [first series](gap-first.json) 12 blocks started one modeled
microsecond before their deadlines and received matching confirmations.
The remaining 60 produced no DATA or application journal writes. In
a separate 72-trial repeat with the selector from the parallel draft,
all normalized frame histories and local summaries matched. The
[procedure and observations](gap-method.md) explain what the
[standalone reader](gap-tools.md) can establish from the captures.
This experiment does not set a protocol-wide timer.

### Reproduce the gap series

Use the [rejoin setup](#reproduce-the-rejoin-comparison) through
extraction of `exercise.zip` into `$out/task`. Then run the
[endpoint tests](test_gap.py), [controller](gap_trial.py) and
[extracted reviewer](gap_kit.py).

```sh
python3 -B -m unittest discover -s "$lab" -p test_gap.py -v
python3 -IB "$lab/gap_kit.py" "$out/gap-reader.zip"
python3 -ISB -m zipfile -e "$out/gap-reader.zip" "$out/gap-reader"
python3 -IB "$lab/gap_trial.py" "$out/task" "$out/guest/router.wasm" "$out/gap"
python3 -IB "$out/gap-reader/$lab/gap_series.py" repeat "$out/gap"
```

## Offline endpoint assignment for a device implementer

Give the implementer only the [instructions](slot-exercise.md) and
cases in `exercise.zip`. Preserve the first answer before handing out
`review.zip`. Both archives contain plain data, instructions and a
manifest. A developer can implement the decision and compare output
without project source, an account, a registry, any signing material
or network access.

The input supplies the trusted outcomes of path selection, time and
policy checks. The task covers one volatile slot, an exclusive deadline,
cancellation, occupancy, snapshot changes, repeated notifications and the
exact 240 bytes released on a start. The request ID uses a simple byte
pattern for this exercise. All retries and completion processing are
out of scope. Use only well-formed exercise data with the C example.

### First comparison

A separate context of the same assistant received only the assignment
and cases. Its [C99 port](slot.c) compiled with Apple Clang 21.0.0 on
Darwin arm64. The first run completed and its output was frozen before
comparison. The [reference adapter](slot_reference.py) used the
[Python endpoint](gap.py) at `2b0be5338df3fd69704038074a56a28531a9c5d4`
with the route choice supplied by the input. It checked the request
journal against each start. The two outputs matched byte for byte.

| Observed result | Count |
| --- | ---: |
| Trials | 1,718 |
| Decisions | 12,060 |
| Waiting / busy / empty | 1,972 / 1,300 / 7,070 |
| Started / cancelled / expired | 282 / 324 / 280 |
| Policy / clock refusal | 508 / 324 |
| Answer bytes | 205,840 |

The first run used the two plain files before packaging. The
[builder](slot_kit.py) at `52b0d3964875c1b188ea0df7fde1156de1c11581`
regenerated them byte for byte. The answer and both archive identities
also matched on a temporary combined tree with
`59590472719d4a7915d776280ec13bcc1326b9dd`.

| File | SHA-256 |
| --- | --- |
| START.md in exercise.zip | `8a2376ef140b528a58200e535ff4b4b29a0751c374e58d316e98397e99156d02` |
| cases.txt | `dddf4c6dddb6c366a2ec5d049d72431f1862e5b7805513a6175795e4379aceb0` |
| slot.c | `ee7302d955ec46256fe6e269a6b7f48bdf8027207dc57520d502a5ecb03eeab5` |
| first.txt and expected.txt | `6ce98c0af20030b7470d14728556be06a43ca72b2b344b94643dd5846ea06eed` |
| exercise.zip | `655465ef0fdbb68118c4c9837270132c741e9984f5aa09c632c9698c73a257d6` |
| review.zip | `d7f33a0403e8e64fe2bdc78bcda80867122b9271230a2bd52beb3d71dd0e3f84` |

### Repeat the project comparison

With the locked Python dependencies installed, start at the repository
root. Only the trusted project example is built here. Use the
[data comparison](slot-review.md) for a supplier answer.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/route-009
python3 -IB "$lab/slot_kit.py" "$out/material"
python3 -ISB -m zipfile -e "$out/material/exercise.zip" "$out/task"
python3 -ISB -m zipfile -e "$out/material/review.zip" "$out/review"
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/slot.c" -o "$out/slot"
"$out/slot" < "$out/task/cases.txt" > "$out/first.txt"
cmp "$out/first.txt" "$out/review/expected.txt"
```

This establishes agreement on a finite decision table within one
project. It does not show implementation by another operator or native
device connectivity. Actual encrypted sends and acknowledgements are
checked separately in the [gap series](gap-method.md).

## Which registry updates may a pending request survive?

The original rule abandons a pending request whenever the registry
advances. The [candidate](grants.py) pins the packet snapshot and both
grants. It checks the latest observed permissions again before sending,
including the return path for the receipt. Both policies use the same
packet encoding and the same exclusive deadline.

| Experiment | Trials per policy | Original starts | Candidate starts |
| --- | ---: | ---: | ---: |
| [Mixed processes, synthetic grants](grants-method.md) | 96 | 12 | 36 |
| [Python participants, local contract reads](grant-evm-method.md) | 16 | 2 | 8 |

Each row was repeated. All starts received matching receipts.
The first row updates only the sender, with every edge listed.
The second installs L on all participants and limits each grant to
14 directed edges. Removing an unused edge changed the effective
grants in the first experiment only. These are counts for specific
schedules. They do not estimate the fraction of traffic a device
will deliver in operation.

The [standalone reader](grant-tools.md) checks public observations
against declared inputs. It does not execute the router or the EVM.
Six checks with deliberately mismatched inputs rejected the changed
checkpoint order, local events, frame count, delivery time, policy
label and effective grant membership. A reviewer still needs endpoint
evidence to confirm the caller's local decisions.

### Reproduce the registry update series

Use the [rejoin setup](#reproduce-the-rejoin-comparison) through extraction
of `exercise.zip` into `$out/task`. Install the locked contract dependencies
in a fresh copy during preparation. The experiment then runs offline.

```sh
(cd contracts/bcp02 && npm ci --ignore-scripts --no-audit --no-fund)
python3 -B -m unittest discover -s "$lab" -p test_grants.py -v
python3 -IB "$lab/grant_kit.py" "$out/reader.zip"
python3 -ISB -m zipfile -e "$out/reader.zip" "$out/reader"
(cd "$out/reader" && shasum -a 256 -c SHA256SUMS.txt)
python3 -IB "$lab/grant_evm.py" "$out/evm"
cmp "$out/evm/observed.json" "$lab/grant-evm-first.json"
python3 -IB "$out/reader/$lab/grant_evm_review.py" "$out/evm"
python3 -IB "$lab/grant_trial.py" "$out/task" "$out/guest/router.wasm" "$out/records"
python3 -IB "$out/reader/$lab/grant_series.py" repeat "$out/records"
```

At `d625c4c0459619641512d51b528c7844783afedd` the reader archive
had SHA-256 `0da2eabf1ec3631a47130eb4fdc94daa13f908b18cbd69e49b21165207dce9aa`.
With the base branch at `254471610f9493c2d1dd3b26e005f3fa81e815aa`
it had SHA-256 `07c7f5849757560cd1ea0b404b9e7be5ebee49c51c753196e8195069e21c40c3`.
Only `experiments/route-001/select_path.py` and the manifest differed
between the two reader archives. The local rehearsal with this base
reused the compiled placement module. It repeated all 192 mixed and
32 contract trials and matched both normalized observations.
See the [PR check](../../.github/workflows/route-009-grants.yml) for
the clean build. The candidate remains experimental. The existing
C99 assignment still specifies the original policy.

## Per-node registry updates

A sender can have a pending request even after the receiver has
written the block. When each participant observed the registry change
on its own schedule, [512 signed trials](propagation-method.md) gave
504 starts, 448 writes and 328 confirmations. Of 176 unconfirmed starts,
120 had a write and 56 had none. The group counts use both endpoint
journals. The sender saw no remote diagnostic. All trials used a
simulated clock and trusted updates under one operator.

### Implement from the instructions

Give the implementer only `exercise.zip` from the [builder](propagation_kit.py).
It contains the [schedule and output format](propagation-exercise.md),
512 inputs and their inventory. The implementer needs no project
implementation, test accounts, network or comparison software. Preserve
their first output before opening `review.zip`. A separate assistant
context used this process to produce a [C99 decision](propagation.c).
The result agreed with all the signed runs. See the [limits and
comparison commands](propagation-tools.md).

| Archive | SHA-256 at `c82f8a70` |
| --- | --- |
| exercise.zip | `0a79015c7fcd631d291362ef2ae7b23c03f3191243ad618c7d325b48463bfda5` |
| review.zip | `eef2456199cd4871316665c7c255e06c0564bb67427e983eda1d25f1765e7c42` |
| reader.zip | `1604e0d8ff00009fe62d4054f6ac5c1522c00b03161a37b83099e775fe1abc36` |

With base `254471610f9493c2d1dd3b26e005f3fa81e815aa` the first
two archives were unchanged and the recording reader was
`5e045f3223455cd00acb50007401c0b111900898de76dd46d29c334d9889b868`.
The reader includes shared BCP and route source.

### Reproduce the per-node comparison

Use a fresh checkout with Python 3.13, the locked BCP dependencies
and Node.js 22. Install the contract dependencies during preparation.
The remaining steps run offline. The C program consumes only well-formed
exercise inputs. The recording reader consumes the public frames and
the separately recorded local observations.

```sh
set -eu
umask 077
ulimit -c 0
out=$(mktemp -d)
lab=experiments/route-009
(cd contracts/bcp02 && npm ci --ignore-scripts --no-audit --no-fund)
python3 -B -m unittest discover -s "$lab" -p test_propagation.py -v
python3 -IB "$lab/propagation_kit.py" "$out/material"
for part in exercise review reader; do
  python3 -ISB -m zipfile -e "$out/material/$part.zip" "$out/$part"
  (cd "$out/$part" && shasum -a 256 -c SHA256SUMS.txt)
done
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/propagation.c" -o "$out/device"
"$out/device" < "$out/exercise/cases.txt" > "$out/device.txt"
cmp "$out/device.txt" "$out/review/expected.txt"
python3 -IB "$lab/grant_evm.py" "$out/evm"
cmp "$out/evm/observed.json" "$lab/grant-evm-first.json"
python3 -IB "$lab/propagation_run.py" "$out/evm/effective.json" "$out/records"
cmp "$out/device.txt" "$out/records/answer.txt"
python3 -IB "$out/reader/$lab/propagation_review.py" "$out/records"
python3 -IB "$lab/propagation_controls.py" "$out/records"
```

## Local router decisions during a registry update

The [two-port observer exercise](updates-exercise.md) provides only
local signed inputs and public registry snapshots. It complements
the schedule-based task above. In [two comparisons](updates-method.md)
the project Go observer matched all 5,792 decisions per series, including
32 local refusals. The observer did not sign or send.

Use Go 1.26 and the verified records from the per-node comparison.
Run from the checkout root with the same `lab` and `out` variables.

```sh
sh "$lab/updates_check.sh" "$out/records" "$out/updates"
```

The [script](updates_check.sh) writes an exercise and separate answer key
under `$out/updates/material`. Give the implementer only `exercise.zip`
and the task ID from `$out/updates/review/id.txt`. After they preserve
their first response, compare the response as plain data against
`$out/updates/review/expected.txt` using `cmp`. Each new recording
has its own task ID.

## Late receipts and a new request

The proposed [client report](settlement-exercise.md) distinguishes
a timely first reply, completion and the current transmission. In
[160 trials](settlement-method.md) the two application commands carried
identical bytes and different message IDs. The 36 old replies received
while the new request waited all left its slot intact. All 160 retries
produced a duplicate delivery decision, with no second write for that ID.
There were 64 timely first replies to X and 48 timely completions of X.
Two project implementations agreed on every report. Timing and local
policy changes were scheduled. A [follow-up](recovery-method.md) tests abrupt stops
of the sender around receipt commit.

### Give another team the client exercise

Send only `exercise.zip` from the [builder](settlement_kit.py).
It contains the description, 2,312 local events and their inventory.
Keep the first answer, target and implementation details before sharing
the [review instructions](settlement-tools.md). Compare data only.
The implementer needs no project code, account or access to a registry.

| Archive | SHA-256 at `00aaa8a5` |
| --- | --- |
| exercise.zip | `87bc47d05e82fabd961e574f3f784e2247dab523dcca4a3ff3e529f24f0f11ef` |
| review.zip | `c546fced2ec30b95eeeebe28a5d77787ff91f9d455ec76cf126fb6f063708356` |
| reader.zip | `462660764b9681d8b4654e452131d5efc63672e3935cf294a62746d2f172d076` |

With #92 at `6324a3353dca881e820c2ae90131d221d508bf54` the first two archives
were identical. Only `experiments/route-001/select_path.py` and the
reader inventory changed. That reader had SHA-256
`208de8c6e59220e38c10a6700dbdb860a67d3805eeee4f75c7bd82259ccb9a1c`.

### Reproduce the client comparison

Use Python 3.13 with the locked BCP environment, Node.js 22, a C99
compiler and shasum. Run from the checkout root. Install contract
dependencies once before the offline steps. The [check script](settlement_check.sh)
builds the three handoffs, runs the participant trial and verifies
the signed records using the separate reader.

```sh
set -eu
umask 077
ulimit -c 0
out=$(mktemp -d)
lab=experiments/route-009
(cd contracts/bcp02 && npm ci --ignore-scripts --no-audit --no-fund)
python3 -IB "$lab/grant_evm.py" "$out/evm"
cmp "$out/evm/observed.json" "$lab/grant-evm-first.json"
sh "$lab/settlement_check.sh" "$out/evm/effective.json" "$out/client"
python3 -IB "$lab/settlement_run.py" "$out/evm/effective.json" "$out/repeat"
python3 -IB "$out/client/reader/$lab/settlement_review.py" "$out/client/records" "$out/repeat"
```

## Sender recovery after a receipt

The [recovery series](recovery-method.md) stops the sender process
around receipt commit and application notification. In two series of
46 stops each, the recovered status and pending notification matched
the [C99 prediction](recovery-first.txt). In ten cases per series the
application saw the same notification again after a stop before the
acknowledgement was saved. The stable key is (sender, message ID, phase).

Give another implementer only the [standalone task](recovery-exercise.md).
Preserve their first answer before sharing results. To reproduce locally,
use the same environment and fresh `out` and `lab` variables as the
client comparison above, after generating the local EVM input.

```sh
effective="$out/evm/effective.json"
python3 -B -m unittest discover -s "$lab" -p test_recovery.py -v
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/recovery.c" -o "$out/model"
"$out/model" > "$out/model.txt"
cmp "$lab/recovery-first.txt" "$out/model.txt"
python3 -IB "$lab/recovery_run.py" "$effective" "$out/restored.txt" > "$out/recovery.log" 2>&1 || {
  tail -20 "$out/recovery.log"
  exit 1
}
cmp "$out/model.txt" "$out/restored.txt"
```

## Draft history

The [attributed draft record](draft-history.jsonl) preserves the original
ROUTE-009 entry and its source commit. The parallel NET-001-L draft assigned the
same sequence number to a different event. At integration, append a new canonical
entry with the next available number and link this qualified record, following the
[concurrent-drafts procedure](../../history/README.md#concurrent-drafts).

The acceptance exercise for IPvX 1.0, including multi-operator implementation
and interoperation, is tracked separately in the [roadmap](../../docs/ipvx-roadmap.md).
