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
