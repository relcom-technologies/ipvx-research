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
connects the [Python routing child](mixed_peer.py) to the existing Go STACK
endpoint over local pipes. Each active participant generates its own keys.
Both build the same synthetic registry from public registrations. The other
40 entries are public registrations from the retained fixture. In one run
Python initiates the handshake and in the other Go initiates. In each run
the peers exchange HELLO, CHALLENGE and CONFIRM, install the same session and
use it for a signed Go route announcement that enters the Python route cache.
The bytes include Ethernet headers. The carrier is a pipe and the clock is
fixed. This tests one ordinary link and one route announcement per run.
Both participants belong to the same project.

```sh
# Activate the locked Python test environment so python3 is available to Go.
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -tags stacklab -count=1 -run '^TestRouteNineMixedSession$' -v .)
```

The [attributed draft record](draft-history.jsonl) preserves the original
ROUTE-009 entry and its source commit. The parallel NET-001-L draft assigned the
same sequence number to a different event. At integration, append a new canonical
entry with the next available number and link this qualified record, following the
[concurrent-drafts procedure](../../history/README.md#concurrent-drafts).

The acceptance exercise for IPvX 1.0, including multi-operator implementation
and interoperation, is tracked separately in the [roadmap](../../docs/ipvx-roadmap.md).
