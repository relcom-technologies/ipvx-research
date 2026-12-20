# ROUTE-009 · Two transit ports during a local registry update

Implement an offline **observer** for the public inputs in this folder.
No accounts, private keys, decryption, signing, network or Relcom software
are needed. Use any language. Keep the first answer, build instructions,
target, source digest and limitations before comparison. Return data only.
The wire profile here is experimental.

## Input and local state

Verify SHA256SUMS.txt. The task ID is lowercase SHA-256 of the exact
bytes of views.json followed by ports.jsonl, including both final LFs.
Compare it with the ID received separately. This identifies the input.
The laboratory supplies the clock, authenticated snapshots, ancestry
and installation times as assumptions. No live chain validation is due.

Each JSON line in ports.jsonl describes a fresh observer. Process cases
1 through 512 in order, first node 8 then node 14 for each case. Use
only that row and the public tables. Node 8 has neighbors 4 and 14.
Node 14 has neighbors 8 and 19. Each event supplies local microseconds
`us`, numeric `from`, numeric `to` and a hex Ethernet `frame` including
MACs. Use file order, including ties. UTC seconds equal 2000000000
plus the integer part of us/1000000. Never reuse state across rows.

Use the supplied profile_id_hex and synthetic base snapshot in views.json
for packet state C. The latest local state L starts at base. At the one
event with both numbers zero and an empty frame, replace L with the
snapshot named by the row's update field, keeping C, sessions and
sequence floors intact. This event precedes any frame at the same time.
Do not advance L before this event. Checkpoint bytes are the 8-byte
number, 32-byte block_hash_hex, 32-byte state_root_hex and 8-byte timestamp
concatenated. Integers on the wire are big-endian. Registry hex denotes
raw bytes. A node's nft_hex is its 32-byte number, its owner_hex denotes
the 20-byte endpoint address, and mac_hex denotes its station address.
Status 1 is active. Role bits 1 and 2 allow endpoint and transit use.

## Process the evidence

Use wire-format.json for field offsets, signed inputs and hashes,
parameters.json for constants and algorithms, and policy.md for directed
path checks. Trust the stated profile ID even if a generic example uses
another one. The task includes ordinary valid traffic and local changes
of permission. An unexpected format, authentication or timing failure
ends the run and must be reported separately.

* Observe both directions of HELLO, CHALLENGE and CONFIRM on each port.
  Check the source MAC, broadcast HELLO or directed destination MAC,
  signatures, identities, roles, epochs, C and both active link directions.
  Match each challenge to the original port and HELLO nonce, and CONFIRM
  to the full challenged transcript and session ID. Replies follow their
  predecessor within 5000000 µs. Session expiry is UTC 2000000200.
  Install the session only after CONFIRM.
* Then process incoming frames only. Verify the immediate peer and
  session, the increasing inbound sequence for that session starting
  above zero, integrity, signatures, C and time. Check ROUTE suffixes
  and their signed path. Check DATA and RECEIPT source and hop signatures,
  immutable binding and ciphertext digest. Routed lifetimes are at most
  30 seconds for ROUTE and 60 for DATA or RECEIPT.
* Require unchanged active path members and directed edges in C and L.
  Apply the directed connection to DATA and RECEIPT separately. Its
  endpoints, epochs, version, status, mask, limits and allowed edge set
  must still agree. Check the actual rules of both snapshots. The addition
  of an unrelated node or removal of an unused edge need not change
  an authorized path. A changed connection can leave the reverse
  direction authorized.
* Report CACHE_ROUTE for admitted ROUTE and FORWARD for permitted transit.
  Report POLICY_DENIED for a transit packet refused by local policy.
  Observe only. Do not generate any frames.

## Answer

Write one ASCII line per incoming ROUTE, DATA and RECEIPT in input order.
No lines for handshake or installation. Six fields, separated by one
space, no header or trailing spaces, LF after every line.

```text
case node us kind latest action
```

All but action are unsigned decimal without leading zeroes. Use numeric
kind 4, 5 or 6 and the checkpoint number of L at that reception.
Record the task ID separately. This task measures local decisions.
It cannot establish that a router can produce the next signed frame.
