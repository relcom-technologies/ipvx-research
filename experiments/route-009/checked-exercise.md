# ROUTE-009 signed local event exercise v1

Check the public evidence for each event before applying the two-port
session rules in links.md. Work offline. Use the supplied synthetic
registry configuration, public keys and clock only. No private material,
network access, endpoint decryption or traffic generation is needed.

## Task and answer

All integers are unsigned big-endian. The first 32 bytes of task.bin
are its identifier. Hash the exact contents of START.md, links.md,
registry.json, parameters.json, wire-format.json, registry-rules.md and
policy.md in that order, then
the contents of task.bin from offset 32. Prefix **each** of these eight
byte strings with its four-byte length. Use SHA-256 on the concatenation.
Compare the identifier to the one supplied by the reviewer before use.
The identifier distinguishes tasks. It is not evidence of origin.

The next 32 bytes are the fixed profile. Then read exactly 41 sections
and require EOF. Each section starts with a fresh registration table
for nodes 1 through 42 in order. Each node supplies 32 bytes of public
Ed25519 signing key then 32 bytes of public X25519 encryption key.
No zero or repeated public key occurs, including across sections.

Read two histories per section, first node 7 then node 13. Ports 0 and
1 on node 7 lead to nodes 4 and 13, respectively. On node 13 they lead
to 7 and 19. Preferred masks are 2 and 0, respectively. A history begins
with a two-byte record count from 1 through 1024. Each record starts
with four bytes of local processing time in microseconds, then a record
as in links.md (operation, argument, length and Ethernet bytes). Times
are nondecreasing within one device history, including recovery. Initial
boot starts each history. The only other operations are recovery boot,
checked receive and committed send (1, 2 and 3). The word checked now
requires **your** public verification below. Dropped events are absent.
A delayed reply appears once at presentation, after its delay.

Copy the task identifier and emit one 201-byte row per record in order
using links.md. Preserve your first result, source and build description.
If evidence is invalid or missing, stop and report the first failing
row and reason separately. Do not return an answer for a partial run.

## Public verification

Use the registry and clock construction in registry-rules.md.
Use wire-format.json and parameters.json for lengths, domains, signing
inputs and constants. Use pure Ed25519 for signatures. Check the static
profile and checkpoint exactly. For each frame require the registered
peer on this port, direction, sender, Ethernet source, destination and
relevant node roles and epochs. HELLO is broadcast. The other frames
are unicast to the adjacent device. Treat outgoing frames as evidence
for the adjacent receiver. Check UTC against the supplied local time.
Use policy.md for endpoint, hop and directed path constraints.

- Verify every handshake signature, including an old reply. Match a
  CHALLENGE to its original HELLO by initiator, responder, port and
  echoed nonce. Match a CONFIRM to that challenge by its full transcript
  and derived session ID. Check both MACs, epochs, roles and checkpoint.
  Each reply must follow its local predecessor by at most 5,000,000
  microseconds inclusive. In this schedule the session expiry is 2000000200.
- Retain the public transcript from each verified CHALLENGE for this
  history and port, including across local restarts. This is separate
  observer evidence. A missed CONFIRM need not prevent checking a
  signature. The device itself must still forget both ports on reset.
  Discard observer evidence at the end of the history. Never use another
  history or infer a live session from the public transcript.
- Check every ROUTE link and suffix signature, even on a session that
  is no longer installed. For DATA and RECEIPT verify the endpoint and
  hop signatures, ciphertext digest and immutable binding. Check the
  configured directions, validity windows and policy. The issued-to-expiry
  intervals are 2 s for a one-node ROUTE, 30 s for other ROUTEs and
  60 s for DATA and RECEIPT. Do not decrypt.
- Apply links.md only after these checks. A valid signature is compatible
  with a superseded attempt or a session mismatch. Such decisions leave
  the installed session and sequence counters unchanged.

The input includes no earlier budget refusals. Local resource policies,
discovery scheduling, relay choices and full-network delivery are outside
this comparison. A complete answer establishes only the requested local
state transitions on these observations.
