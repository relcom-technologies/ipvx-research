# ROUTE-003 · Choosing among twelve signed paths on 42 nodes

## Question

Can a router use all seven hops allowed by the BCP 0.2 path format,
change to a disjoint path on carrier loss without a registry write, and
then stop using each path as transit rights disappear? Can another
implementation verify the captured choices and envelopes?

## Procedure before measurement

Use one local operator, 42 logical nodes, separate keys, receive state
and in-memory journals. A single child runs them in a serial event loop.
Use 52 private Linux veth pairs in a disposable container with no external
network, host mounts or production keys. Use a read-only root, 1 CPU,
384 MiB of memory, 48 processes, 96 MiB of temporary storage, a 120 second
timeout and only NET_ADMIN and NET_RAW to set up the lab. Drop the child's
capabilities. Check all 104 link ends for absence of IP addresses and the
namespace for absence of routes. Remove all temporary links. Use a fresh
container in each direction, starting with node 1 as source.

Use endpoint 1 on the left and endpoint 2 on the right. For base b in
{3, 23} and j from 0 through 5, let q be the integer quotient j / 2.
The paths from left to right are the following node numbers.

```text
[1, b, b+1+q, b+4+j, b+10+j, b+16+q, b+19, 2]
```

Include both directions of every adjacency. The left group contains
the first three positions and the right group the last three. The two
middle positions belong to a transit group. These are three logical
policy regions with one synthetic registry, under one administration.
The two families share only endpoints. No node may have over four peers.
Every hop costs 1 in family 3 and 2 in family 23. Add j on the middle
link. Rank permitted choices as in [ROUTE-001](../route-001/README.md).
Use the original BCP core, including its four-peer limit, 64 route slots,
five-second local lifetime, signature checks and control frame limits.

1. Establish all 52 sessions with signed HELLO, CHALLENGE and CONFIRM.
   Space arrivals of HELLO at each receiver by at least one second.
   Anchor synthetic UTC second 2000000000 to elapsed monotonic time.
2. Advertise the two endpoints. Forward verified suffixes only toward
   the opposite side under the configured export policy. Each relay
   prepends its own edge and signs only for itself. Require 12 distinct
   usable paths at each source, with deterministic costs and ordering.
   Record cached advertisements and encoded bytes per router. Check a
   209-byte plaintext cannot be sent on any eight-node path.
3. Send 208 plaintext bytes as encrypted DATA via family 3, j=0.
   Require a new delivery after seven hops of exactly 1,514 Ethernet
   bytes each without FCS. Withhold the first receipt before transmission.
   Lower the relay ends of the two outer links of that family. Confirm
   local carrier loss at both endpoints. Leave registry state unchanged.
4. Trigger an immediate retry on observed carrier loss. Use the same
   logical request, a fresh packet and family 23, j=0. Require a duplicate
   at the destination and an authenticated phase-one receipt in return.
   From confirmation of the two carrier changes allow at most one second
   to choose a backup and two seconds to verify its receipt. Record
   time to lower the links separately. This is a scheduled two-link cut.
   Silent loss and distant failure detection are outside this run.
5. For each j in order from 0 through 5, supply an updated synthetic
   latest view revoking both directions of that family's middle link j.
   Keep the packet checkpoint fixed. After each of the first five updates
   require a fresh request and receipt through the next still-permitted
   lane. After the last update require no usable path in either direction.
   Do not refresh routes. Show the final decision is reached while the
   original routes are young enough to use. Check a counterfactual
   without withdrawals in separate state so expiry cannot explain refusal.
6. Require six unique deliveries, one duplicate, six receipts and no
   plaintext at a relay. Expect 156 setup frames, 136 advertisements,
   49 DATA frames and 42 receipt frames. Each receiving tap must observe
   the exact bytes delivered to the corresponding socket. Require matching
   link counters, zero drops, C99 decoding, Python replay and a Go check.
   Preserve any failed observation before revising the procedure.

Separately exercise lengths two through eight and the nine-node refusal
using local BCP sessions. Test each exact DATA size limit and one extra
byte. Fill a 64-entry cache under the control rate, try one more, then
exercise aging and recovery. No traffic from these probes belongs to the
captures. All keys are public fixtures. The experiment grants no live
permissions or standards status.

## Preparation failure and revised procedure

On 2026-12-19 the first attempt at `f2ac0562bd0b936bafcdb9d9e791e70c60b5c1e1`
stopped in the supervisor's isolation guard before any interface
creation or packet. Python raised AttributeError because a dictionary
keys view has no intersection method. There was no PCAP. Replace that
test with the keys view's isdisjoint operation. Check both a clean and
a colliding inventory in isolation before attempting source 1 again.
Keep all resource limits, guards and acceptance criteria unchanged.

## Incomplete capture and revised clock procedure

Source 1 at `706e037a09edaf4605336cae5cf16322768b8e2f` completed the
52 handshakes. The tap then stopped because its next wall-clock sample
was no greater than the last at microsecond precision. The partial
capture contains 156 setup frames and 14 advertisements. The failing
value was never stored. Equality and backward motion cannot be distinguished.
No DATA, carrier cut or valid performance measurement resulted.

For both new runs, sample a wall-time anchor once at startup. Timestamp
each PCAP record with that anchor plus measured monotonic elapsed time
at the tap. Record the separate raw wall samples for diagnosis. Require
strictly increasing PCAP times and each tap between the preceding and
current receive observations. Never clamp or increment a clock sample.
The synthetic UTC clock for BCP, monotonic deadlines, traffic, failure
injection and all acceptance bounds stay unchanged.
