# ROUTE-001, local failover on BCP 0.2

Proposed offline test for [distributed routing](../../docs/ipvx-roadmap.md).
Two alternatives connect A to B via separate relays R and S. Both must be
authorized in advance. No change to the chain, BCP bytes or frozen fixtures.
The test uses the reference core, public fixture keys, synthetic state and
pre-established local sessions. There are no live links or time measurements.

## Procedure

1. B signs a route origin on each link. A relay accepts the advertisement
   through the normal BCP receive checks. It prepends its own edge and
   signature while retaining B's signature. A verifies each advertisement.
2. On each send, obtain the current candidates from the core under a single
   verified state view and clock. Exclude a down first hop, an expired
   session, a stale advertisement or a path containing the source. Check
   each possible first edge, the signed suffix, the current endpoint
   connection, traffic class and ciphertext size against both C and L.
3. Rank permitted choices by total edge cost, then hop count, numeric node
   sequence, edge identifiers with versions and session ID. Choose the
   minimum. A cheaper local edge that the connection excludes cannot lower
   a path's cost. With no candidates, stop. A link coming back needs a live
   session and an unexpired announcement.
4. Send encrypted data over the primary path, lose the first hop, retry the
   same logical message on the alternate path, then restore the link.
   The receiver must report one new delivery and one duplicate. Revoking
   the alternate transit must prevent failover onto it.

Reject loops and signature changes. Test equal costs in both announcement
orders, link loss, recovery, changed policy, expired advertisements and no
permitted path. Two parallel rules between the same nodes can have equal cost.
The core list then keeps their arrival order, so use the choice from step 3
instead of the first entry of that list. A single unexpected route, forbidden delivery or duplicate
execution fails this local test. An injected link state is not a failure
detector. Measuring detection, convergence, packet loss and state growth
across independently operated routers remains open.

[STACK-004](../stack-004/README.md) exercises the selection rule over
isolated Linux veth pairs with receiver-confirmed failover after local
carrier loss or an unresponsive relay. Its two cases share the same
STREAM-001 retry timer and one administrator.

[ROUTE-002](../route-002/README.md) keeps both relays up. It separates
local cache expiry from withdrawal with eight requests already in flight.

Run from the repository root with the BCP Python requirements installed.

```sh
python3 -B -m unittest discover -s experiments/route-001 -v
```
