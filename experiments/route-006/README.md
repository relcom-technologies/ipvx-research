# ROUTE-006 · Staggered starts and local router replacement

## Procedure fixed before measurements

Can the 42 [ROUTE-005](../route-005/README.md) participants discover
their neighbours when they start at different times? Can they recover
without a controller after a routing process loses all its sessions?
Test the BCP 0.2 wire profile unchanged. This is a local Ethernet
experiment with a supplied public registry. It cannot establish
independent operators, external finality or a standards decision.

Run the four cases once each, in order, with fresh identities. Use
separate disposable read-only Linux ARM64 containers, 4 CPUs, 2560 MiB
memory, 192 tasks, 96 MiB temporary storage and 90 seconds per case.
No host mounts, external network, credentials, wallets or transactions.
Keep the 52 private Ethernet pairs up without IP addresses or routes.
Observe carrier, interface and loopback counters and link removal.
The common test supervisor distributes the public roster, clock origin
and one local fault flag per wrapper once, then closes the pipes before
time zero. Its remaining work is observation, accounting and cleanup.
No further routing instructions or central process restarts.

Each of the 42 local wrappers drops capabilities before generating
fresh Ed25519 and X25519 keys. It owns only its assigned ports.
A local wrapper keeps its own identity, checkpoint journal on tmpfs
and prebound sockets across the death of its child. It discards and
accounts for ingress while the router is absent. Each new child starts
from a clean BCP core. It gets neither previous link sessions, pending
handshakes, sequence numbers nor cached paths. Retain the checkpoint
across a replacement and verify it before the new router starts.
The parent records the actual child exit status. The test trusts this
local account, the isolated container, clock, journal and worker code.
Loss of the whole machine, power failure and hostile hosts are outside
the observation. No private key leaves its local process family.

### Inputs and timing

Use the [public parameters](profile6.py), the same 52 links, roles,
directed edge prices, permission and 208-byte test messages as ROUTE-005.
All times below are seconds. Use a single host monotonic clock for
observation, with synthetic UTC second 2,000,000,000 at the origin.
Start each router at 0.1 plus 0.04 times the remainder of 37 times
its ID divided by 43, except endpoints 1 and 2 at 2.2 and 2.45.
Allow up to 0.25 seconds of scheduling delay. All protocol and
application timers below use the **actual local boot** as their origin.
Only the failure injector, initial delays and observation stop use
the common experiment clock.

1. For each adjacent pair let the higher configured degree initiate.
   Break a tie using the smaller numeric ID. At local age 0.1 and
   every 3.2 thereafter send a fresh HELLO on each such port still
   missing a session. An inactive port drops the frame. An active
   router applies the BCP limit of one incoming HELLO per second.
   Record every refusal. The only permitted protocol rejection during
   normal traffic is a rate-limited HELLO. Require at least one initial
   drop, one rate rejection and a successful retry for each failed
   port. Complete all 52 handshakes by 8.8. Each accepted session
   expires at synthetic second 2,000,000,200.
2. Each endpoint originates fresh advertisements on both ports at
   local ages 6.8, 9.8, 12.8, 15.8, 18.8 and 21.8. A relay extends a
   signed suffix only from its neighbour, as in ROUTE-005. Retain the
   30-second UTC lifetime and five-second local limit. Account for
   every expected export including those arriving at an absent router.
   No export beyond an absent router. Finish each direction of each
   wave within one second of its scheduled start.
3. At local ages 0.3, 8.2, 17.2 and 23.2 both endpoints independently
   choose a path for a distinct request. Require no path and no packet
   on the first attempt. On the second and last require twelve choices,
   cost 7 and the primary path. For the third use the table below.
   Complete each accepted request and receipt within 0.75 seconds of
   the scheduled DATA attempt. Require seven hops each way, a separate
   choice for the receipt, unchanged immutable fields, one new delivery
   and correct content. A refusal emits no packet.
4. For selected routers save the local observation segment at 13.6
   between waves and terminate the router process with SIGKILL. Require
   the wrapper to observe signal 9 by 13.9. After 6.5 seconds of local
   outage start a new router. Require four fresh sessions per replacement
   and all replacements connected by 20.95. Each affected node is an
   initiator on all its ports. No endpoint receives the case label.
5. Stop at 27.0. Require exact agreement between worker TX, peer RX,
   passive tap bytes and counters, zero kernel drops and zero loopback
   traffic. Check framing in C99. Verify the signed reports and public
   traffic offline in Python and Go. For every replaced direction,
   replay a prior signed advertisement in two disposable receivers at
   replacement time with fresh replay floors. Only the previous session
   should accept it. The new one must give `AUTH_FAILED`. No such
   probes enter the live links. Check no key reuse between cases.

| Case | Terminated routers | Third attempt from either endpoint |
| --- | --- | --- |
| steady | none | twelve candidates, cost 7 |
| left | 3 | six candidates, cost 14 |
| right | 22 | six candidates, cost 14 |
| split | 3 and 42 | no route and no packet |

This procedure tests initiator loss at a quiet boundary while the
network continues. Silent loss of a responder with its initiator
still holding a session, in-flight loss, asymmetric links and independent
clocks remain open. The deployment supplies peer IDs, link orientation,
degree and export policy. The routing protocol controls retry timing
and path selection within those constraints.

Stop on the first discrepancy. Preserve partial observations. Record
any revision to the procedure in the working branch before retrying.
Keep repairs to offline readers separate from repeated measurements.
