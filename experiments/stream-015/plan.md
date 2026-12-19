# STREAM-015 · Can the alternate renew without a central timer or grant?

## Scope and predeclared decisions

Use [STREAM-014](../stream-014/README.md) at
`a0c2236da173102bd10d3f0233ed330139c7e971` as the baseline. Its observer decided at
2.5 seconds to extend all eight grants. Here the file sender must
initiate the exchange from its own clock. Each participant must decide
using its own local state. The supervisor can move bytes, disconnect
links, omit a specified submission and record events. It must have no
refresh timer, grant constructor or command to trigger a retry.

One operator and one computer only. Reuse 42 synthetic BCP identities,
52 in-memory links, the signed two-path opening and policy of the
`final` case, the two distinct 43,520-byte public files, and the same
site C loss at the first submission of the final digest ACK. The full
file is already on disk at that point. The question concerns the
sender's confirmation of delivery. All test identities are public.
Use local pipes only. No sockets, wallets, live registry, external
service, VMs, network rule changes or production access.

## Proposed experiment

1. After verifying both IXO3 receipts, provision eight separate
   processes on the alternate path. Each must replay its own adjacent
   control history, hold one BCP Core and sample elapsed time locally.
   The six interior processes each own one C forwarding instance.
   Endpoint control processes can only write their own worker's
   grant pipe. Keep the Go and Python file processes and their
   original retry logic. Leave all control inputs open through exit.
2. While the last batch on the primary is unconfirmed, the sender
   issues a single renewal request at local age 2,500,000 µs, allowing
   150,000 µs of scheduling delay. A signed ROUTE propagates from
   sender to receiver. The receiver checks the exact reverse path
   back to the sender, extends its local grant and originates a
   fresh ROUTE bound to the first announcement. On the way back,
   each relay checks both signed suffixes before extending only
   its own grant and exporting to the next peer. The sender is last.
   The original 4,000,000 µs expiry is exclusive. No local extension
   can exceed 6,700,000 µs from that worker's start. Require the whole
   successful exchange within 500,000 µs of observing the request.
3. Bind renewal to both IXO3 contexts, profile, packet and latest
   checkpoints, ordered alternate nodes, rules in both directions,
   sessions, source, object length, lane and deadlines. Only the
   original path may be renewed. Reject stale or substituted
   sessions, a changed checkpoint, either withdrawn direction,
   reordered or repeated announcements and clock regression.
   [The local profile](profile.md) specifies how fresh advertisement
   nonces bind the two waves. No change to BCP 0.2 or IXB2 is adopted.
4. Run sender 2 (Python), then sender 1 (Go). For each sender run
   `pass`, `outbound`, `inbound` in order. With no additional loss
   expect 14 renewal submissions, eight grants, two repeated chunks,
   287 bulk crossings and five accepted ACKs. Accept the retry at
   least five and less than seven seconds after the initial final
   batch, before the extended deadline. Reopen both files and check
   every byte.
5. For `outbound`, discard the fourth outward ROUTE before ingress.
   Expect four submissions, no extensions and both endpoints to
   expire at four seconds. For `inbound`, discard the fourth return
   ROUTE before ingress. Expect eleven submissions, extension at
   the receiver and three relays only, sender expiry at four seconds
   and receiver closure at 6.7 seconds. In both loss cases allow
   150,000 µs of scheduling delay, four accepted ACKs, 266 bulk
   crossings, zero retries and no sender success. Preserve local
   partial grants until expiry. Never promote partial success to an
   end-to-end permission.
6. Limit each trial to 20 seconds. Stop on the first unexpected result
   and preserve its records before considering a new series. Keep
   opening and traffic captures, renewal submissions, per-worker
   observations and endpoint timing evidence. Verify all recorded
   frames, drop positions, signatures, bindings, ACKs and deadlines.
   CI must replay retained evidence without a timed rerun.

The clock origins can be compared on this host. That does not
establish synchronization or autonomous start across sites. The
opening, synthetic registry and provisioning remain under one
operator. This experiment cannot prove live revocation, licensing,
independently authored stacks, physical separation or IPvX 1.0.
