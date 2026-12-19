# Router port v1 implementation notes

These clarifications supplement START.md. They do not change the supplied
profile or wire bytes. The first specification-only trial used the original
task without this file.

## Identity and direction

In the 360-byte routed core, `source_ipx` at offset 80 is exactly the
20-byte `owner` of the node named by `source_nft` at offset 100.
`destination_ipx` at offset 132 is the 20-byte `owner` of the node named
by `destination_nft` at offset 152. Offsets start at the first core byte.
Registry hex decodes directly into bytes. These fields identify the
endpoints for this direction. A RECEIPT travels back with its own source,
destination, key epochs and directed connection. Never substitute a
transit router's owner, a link address or a signing key.

For each routed packet, check the following before forwarding.

- Both endpoint entries and their key epochs match the registry. Check
  the connection rule ID, version, endpoints and epochs in this direction.
  Match each adjacent pair to its directed edge, including the edge rule,
  version and endpoint epochs. Every rule must be active. Every edge rule
  ID must be in the connection's `allowed_edges`.
- DATA uses traffic class 0, RECEIPT uses class 1. The connection and
  each edge must have a nonzero `traffic_mask & (1 << traffic_class)`.
  The ciphertext length, including the authentication tag, is at least
  16 bytes. It must not exceed any of their `max_ciphertext` values.
  For a path of p nodes, require `p - 1 <= max_hops <= 7` and
  `max_hops <= connection.max_hops`.
- The incoming hop index identifies the sending neighbour. The next node
  is this router. A transit router requires one more node after itself.
  Its output advances the index by one and signs the new hop. The
  endpoint header and immutable section remain byte-for-byte identical.

## Fresh values and sequence numbers

Generate each new initiator nonce, responder nonce and locally originated
advertisement nonce with a cryptographic random generator. Use 32 bytes,
exclude the all-zero value and do not reuse an identifier during the trial.
The replay keeps a trial-wide record across restarts. An echoed nonce,
an extended route's original nonce and a copied transcript are deliberate
references to earlier values.

The sender increments by exactly one for each sequenced transmission on
a session, beginning at 1. A sent frame consumes its number even when the
test queue omits it before the receiver. The receiver accepts a strictly
increasing number, allowing gaps after omissions. Keep the two directions
separate. Sequence floors and counters belong to a session. Do not copy
them to its successor. At the maximum unsigned 64-bit value, stop sending
on that session. Never wrap to zero.

## Recovery and deadlines

For a pending handshake and a cached ordinary route, the five-second
local deadline is inclusive. Use monotonic microseconds. An item created
at time T remains within its local lifetime at T + 5,000,000 and is
expired at T + 5,000,001. Still check the UTC expiry, supersession
and all ordinary validity requirements independently.

For the specified transit ports a one-node ROUTE is the immediate return
from the peer. Accept it only on a provisional link, with sequence 1,
no edges and exactly two seconds between issue and expiry. Its issue
time in whole seconds is the receiving node's UTC or one second earlier.
A normal ROUTE has exactly 30 seconds between issue and expiry.
If the short return was omitted, a valid normal ROUTE with sequence 2
can be the first observed frame on this session. Release the provisional
link before checking global readiness. If this was the last missing
link, extend and send that very announcement in the same event.

## Controller output

The final JSON fields `frames` and `events` are integer counts for the
whole queue. `samples` counts regular participant events only.
`restored` is the sorted list of assigned nodes observed after a second
boot and subsequent forwarding, including an empty array when none restarted. An acknowledgement
does not by itself prove a process exit. Keep OS exit observations separately.
Only the supplied offline profiles and test identities are in scope.
