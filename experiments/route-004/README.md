# ROUTE-004 · A silent transit failure with live first hops

## Question and limits

Can a sender recover when an interior relay disappears, all first hops
still have carrier and the cheapest signed route is still admissible?
Test a missing request and a missing receipt separately. Neither end
gets a failure notification. A timer may suggest a different route.
It cannot prove which relay failed or grant any new right.

This is a proposed local routing and retry policy. Keep the BCP 0.2
wire format and registry checks unchanged. Use the same public fixture
as [ROUTE-003](../route-003/README.md), one synthetic checkpoint, 42
logical nodes, 52 Linux veth pairs, twelve signed routes per endpoint
and one operator. Reuse its bounded container and clock. No external
network, host mounts, private credentials, wallet or chain operations.
Use one CPU, 384 MiB of memory, 48 processes, 96 MiB of temporary
storage and a 120 second limit. Only the supervisor needs NET_ADMIN
and NET_RAW. Drop both before setup traffic. Check for no addresses on
the fixture links, no external routes and carrier on all links before
and after the trial. Remove all links.

## Procedure fixed before measurement

Use fresh isolated containers in the order a-data, b-data, a-receipt,
b-receipt. Source a is node 1 and source b is node 2. For each trial:

1. Establish all sessions and propagate both origins as in ROUTE-003.
   Keep the same keys, payload and message ID derivation with request
   indices 0, 1 and 2. Verify all twelve eight-node routes at each end.
   Move relay 7 to a separate process with its admitted sessions and
   sole ownership of its two application sockets. Passive taps remain.
2. Exchange request 0 and a phase-one receipt over the cheapest path
   through 7. Require seven actual hops each way. The isolated relay must
   validate and forward both packets before the failure injection.
3. In data mode stop that process with SIGKILL and reap it before
   sending request 1. In receipt mode deliver request 1 before stopping
   the relay and attempting the receipt. Require a capture at the failed
   relay's input and none on its next hop for that packet. Do not remove
   any links, withdraw advertisements, modify session state at endpoints
   or change the registry. Never feed the process status, loss location
   or mode into the route selector.
4. Wait for a receipt using a one-second monotonic deadline from the
   first send of request 1. Before this deadline no retry is permitted.
   Show that ordinary selection at timeout still chooses the old path.
   For a single retry exclude that path and every transit node on it.
   Recheck signatures through normal route admission, time, size, session
   and permissions. Rank the remainder by ROUTE-001. Stop if none qualify.
   Require the first backup transmission within 1.5 seconds and a valid
   phase-one receipt within two seconds of the original send.
5. The retry has the same logical ID and payload with fresh encryption,
   packet ID and hop signatures. Require NEW after lost DATA and DUPLICATE
   after lost RECEIPT. Send responses on the exact reverse node sequence
   only if independently advertised, current and authorized for receipts.
   After the successful retry keep the same exclusion for two seconds
   on this flow. Exchange new request 2 during that interval. Expect three
   distinct deliveries and three recorded receipts overall.
6. Retain the PCAP, observations and supervisor report. Match every frame
   with the link counters and C99 structural decoder. Replay all signatures,
   authorization, contents, decisions, partial transmissions and times
   offline. Check the last input to the stopped relay hypothetically.
   It was never processed by the dead relay. Test timer boundaries, a late
   receipt, withdrawal, expiry and a missing reverse route separately.
   Preserve any failed attempts and describe the change before repeating.

The shared driver controls the other 41 nodes in one event loop and
schedules the failure. This does not isolate trust domains or test a
real WAN, multiple simultaneous failures, an asynchronous routing
protocol, automatic repair, congestion or process recovery. A process
exit and local timers rely on host observations. Captures alone cannot
prove them.

## Recorded measurements

The [procedure](https://github.com/relcom-technologies/ipvx-research/commit/fc974cb4cf000259eb329d4b5e0d582611f3dc91)
preceded the [run revision](https://github.com/relcom-technologies/ipvx-research/commit/bfa82651b11c31e84dceebccf36b82a39ebdb317).
All four runs completed on 2026-12-19 on Linux ARM64 with the same image
as ROUTE-003, `sha256:3f60d73a717ae9080c97c8c2232867d523ef1c48eee109831f17d5c76f4dd5e0`.
The table uses elapsed microseconds from the start of request 1, just
before recording the outgoing request and submitting its first DATA.
The final column starts at the observed timeout. Octets include Ethernet
headers and exclude FCS.

| Case | Frames | Octets | Timer fired | Retry started | Receipt validated | Timeout to receipt |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [a-data](evidence/a-data/report.json) | 337 | 248108 | 1006286 | 1018231 | 1032158 | 25872 |
| [b-data](evidence/b-data/report.json) | 338 | 249622 | 1003962 | 1015785 | 1032428 | 28466 |
| [a-receipt](evidence/a-receipt/report.json) | 345 | 259940 | 1006257 | 1017144 | 1031385 | 25128 |
| [b-receipt](evidence/b-receipt/report.json) | 344 | 258496 | 1003606 | 1015825 | 1029127 | 25521 |

All 104 interfaces retained carrier and recorded no kernel drops. The
stopped worker owned the only receiving application sockets on node 7.
A separate tap saw the frame enter that node. The interface still counted
the incoming frame even though there was no application left to relay it.
The gap before recovery is dominated by the one-second timer. The
[faster ROUTE-003 observations](../route-003/README.md#measurements-on-2026-12-19)
start after both ends already reported carrier loss.

In every case ordinary ranking at timeout still chose the path of cost 7.
The next five cheapest routes also passed through transit nodes on that
path. Filtering them left six candidates and selected cost 14. In each
direction the retry and request 2 went through the disjoint group.
Each run ended with three unique deliveries and three receipts. Only
the two lost receipts produced a duplicate at the destination.

## Local policy for another implementation

Use one outstanding logical message per source, destination and connection.
Measure time in integer microseconds on the local monotonic clock. Persist
the original ID, plaintext and request hash in the request journal before
sending. The trial uses an in-memory journal. The deadline starts immediately
before this write. These policy choices do not create new BCP error codes.

* A validated matching receipt closes the request. A recorded phase 1 or 2
  suppresses another attempt, including a race at the timer boundary.
  Never count a second receipt as another completed request.
* After 1000000 µs and strictly before 2000000 µs, consume the single
  retry opportunity. Recheck all [ROUTE-001](../route-001/README.md)
  conditions including the current connection and both state views.
  Remove the original node sequence and any candidate whose interior
  intersects its interior. Restart ranking from current advertisements.
  Do not lower another node's rights or extend a route's expiry.
* Match the original request on retry. Only the packet, encryption and
  forwarding material change. Derive a phase-one response from authenticated
  DATA, including on duplicate delivery. Select a current, independently
  permitted path with the exact reverse node sequence. Reverse edge rules,
  sessions and signatures are specific to that direction.
* Accept a valid receipt for the retry deadline through 2000000 µs inclusive.
  If it arrived on the reverse of the selected alternate, keep excluding
  the original interior on new selections for 2000000 µs, ending at equality.
  An original-path reply can close the request without confirming the
  alternate. A late reply cannot retroactively meet the time bound.
  On missing authorization stop sending. After a second lost attempt
  the outcome remains unknown. Further retry, probing and persistent
  suppression across restarts are outside this exercise.

The [tests](test_retry.py) include a cheaper candidate with a different
first hop which rejoins the failed route at nodes 7 and 13, revoked
reverse rights, missing announcements, clock rollback and receipt races.
Only these separate offline controls add two links to the fixture.

## Replay from the portable inputs

Read the registry identified by [inputs.json](evidence/inputs.json)
and verify its digest. Use only its initial checkpoint, edges, nodes,
connections, interfaces and UTC origin. Ignore the ROUTE-003 changes
and trials. Apply the same [public test key and payload rules](../route-003/README.md)
with j as the request index. Here j is independent of route index.

For each of the four captures, verify its digest and match Ethernet sources
by MAC. The receiver array identifies the receiving node including for
broadcast HELLO. Tap times are PCAP times minus `anchor_us`. Use the
parallel `observed_us` clock for admission with UTC seconds equal to
2000000000 plus elapsed whole seconds. A tap must lie between the previous
and current observations. The first 292 frames establish the same 52
sessions and 136 authenticated exports as in ROUTE-003.

For each subsequent packet the schedule gives selection start
(`picked_us`), dispatch start (`sent_us`) and local result (`end_us`).
The latter includes the wait on a stalled packet. The host samples
`kill_confirmed_us` after reaping the worker and `timeout_us` immediately
after the timed-out attempt. Both refer to the same elapsed clock.
Use the sequence in the procedure. Verify each packet through all seven
hops or through its final recorded ingress to 7, preserving immutable
bytes. Reject a retry before the timer, a fabricated final hop,
an unadvertised return path or a second execution. The last partial
frame permits offline validation with the public test keys. It supplies
no delivery evidence.

The Go input reader needs only the two input JSON documents and the
four ROUTE-004 PCAPs. It reconstructs the fixed deployment, admitted
routes, prices, timings and packet contents. The Python reader also
checks application journals, the full host ledger and link counters.
Neither program is independently authored by a manufacturer.

## Reproduction

From a source checkout with the same dependencies as ROUTE-003:

```sh
set -eu
lab=experiments/route-004
python3 -B -m unittest discover -s "$lab" -v
python3 -I -B "$lab/verify_silent.py"
python3 -I -B "$lab/verify_silent.py" inputs | cmp - "$lab/evidence/inputs.json"
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -tags stacklab -count=1 -run '^(TestSilentMeshCapture|TestEthernetSilentInputs)$' .)
```

To test an extracted input archive set `IPVX_INPUTS` to its absolute
root and run only `TestEthernetSilentInputs` from the same Go directory.
For a new trial prepare the local Linux image and fresh output directory
as in [ROUTE-003](../route-003/README.md#reproduction-from-a-source-checkout).
The following commands stop only the isolated test child per trial.
Retain partial outputs on failure. New ciphertext and timings will differ.

```sh
set -eu
lab=experiments/route-004
for mode in data receipt; do
  for source in 1 2; do
    if test "$source" = 1; then label=a; else label=b; fi
    trial="$out/$label-$mode"
    bash "$lab/capture.sh" "$image" "$out" "$source" "$mode"
    python3 -I -S -B experiments/route-003/unpack.py "$trial.tar" "$trial"
    python3 -I -B "$lab/verify_silent.py" "$trial" "$source" "$mode"
  done
done
```

The driver waits on the next ingress and requester sockets at this
specific relay boundary. It models one pending request and stops on
unscheduled traffic. A general asynchronous endpoint must handle other
traffic while its timer runs. Process isolation begins after session
setup and shares public fixture data inherited at fork. No security
boundary between operators follows from this process split.
