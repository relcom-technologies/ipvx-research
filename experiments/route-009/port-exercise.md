# IPvX ROUTE-009 router port v1

Implement a transit router and a local controller. This draft uses BCP 0.2
Ethernet frames in an offline 42-device queue. Your controller exchanges
JSON lines with that queue. It supplies **only** the assigned nodes. Your
routers construct and check real signed frames. The controller handles
local process lifetime. No IP, DNS, registry service, wallet, network
interface, project account or vendor SDK is involved.

Keep your first source revision, build instructions and environment before
using the separate test harness. Record the label of each trial, the first
outcome and the controller's local exit observations. Give the reviewer the
resulting data file and its digest, never private keys or a program to run.
Keep the task, harness and test data local. This research exercise grants
no additional licence.

## Starting a trial

There are three assignments. `node7` uses node 7, `node13` uses node 13
and `pair` uses both. Run each with the five queue schedules `single`,
`passive`, `cross`, `answer` and `both`. Use a fresh directory per router
per trial. Use a separate process for each assigned router. Do not send
the schedule, peer restart status or expected results to a router.

After freezing your implementation, use the reviewer's offline queue.
With its Python environment active, your controller may start the queue
as a child of its own using the following argument list. Substitute the
chosen schedule, assignment and a new local file name.

```sh
python3 -I -B experiments/route-009/router_port.py run cross pair trial.json
```

Connect queue stdout to your controller's input and its stdin to your
controller's output. No shell is needed. Keep diagnostics off both data
streams. Use one ASCII JSON value per LF-terminated line, flushing after
every write. No duplicate keys, extra fields, floats or nulls. Use JSON
integers for node numbers and times, booleans for readiness, and lowercase
hexadecimal strings without prefixes for bytes. Stop on any unexpected
input, nonzero exit, timeout or premature EOF. The queue sends the first
line. A controller can allow 120 seconds of wall time for a trial. Model
time advances only on queue events.

1. The queue sends an object with `schema` equal to
   `IPvX/ROUTE-009/port/1`, `nodes` equal to the assigned node numbers
   in ascending order, and `profile` equal to the hex profile from
   `registry.json`. Check all three before proceeding.
2. Each assigned router creates fresh test-only Ed25519 and X25519 keys.
   Return a single JSON object (at most 1024 bytes including LF) mapping
   each assigned decimal node number as a string to its pair of hex
   public keys in that order. Each public key is 32 bytes
   and must not be all zero. All 84 keys must be distinct.
3. The queue returns the 42 public pairs as an array, node 1 first.
   Check the assigned keys, derive the checkpoint below and retain the
   roster for booting those routers. No reply is due to the roster.
4. For each event, finish its reply before reading the next event.
   The controller must not synthesize missing input. The queue handles
   omissions, downtime and port order. Never send spontaneous frames.
5. The final object has `done` equal to true and fields `mode`, `nodes`,
   `restored`, `samples`, `readiness`, `frames`, `events`, `trace` and
   `evidence`. The digests `readiness`, `trace` and `evidence`
   use SHA-256. `restored` is a sorted array of the assigned nodes observed
   to reboot and resume forwarding, possibly empty. `samples` counts the
   assigned nodes’ regular events across all boots, excluding halts and omitted
   input. Compare `restored` with your own restart record and `evidence`
   with the digest of the exact saved file including its final LF. Do not
   reply. Require EOF, queue exit 0 and clean final exits for every router.

## Registry and clock

The public file `registry.json` supplies the profile, base UTC, interfaces,
nodes, directed edges and connections. Status 1 denotes an active record.
The two allowed endpoints are 1 and 2. Routers use role 2. The simulation
trusts this static view as both packet and latest state. Do not derive a
new profile ID or contact a chain. `checkpoint-example.json` supplies a
separate **public sample only**. Never reuse sample keys in a trial.

Build three arrays of arrays. Sort nodes by numeric NFT and other records
by rule hex in ascending byte order. Include all records. Fill the missing
key columns from the roster. The field orders are as follows.

- Nodes use `nft, owner, epoch, signing_key, encryption_key, status, roles`.
- Edges use `rule, source, destination, version, source_epoch, destination_epoch, cost, max_ciphertext, traffic_mask, status`.
- Connections use `rule, source, destination, version, source_epoch, destination_epoch, traffic_mask, max_hops, max_ciphertext, status, allowed_edges`.
  Sort each allowed edge array by rule hex.

Encode `[nodes,edges,connections]` as compact ASCII JSON without whitespace
or a final LF. Use decimal integers without leading zeros. Root is SHA-256
of those bytes. Block is SHA-256 of the concatenation of the 32 profile
bytes and 32 root bytes. The 80-byte checkpoint is u64(1), block, root,
u64(2000000000) concatenated in this order. All wire integers are unsigned
big-endian. Trusted UTC is 2000000000 plus the integer part of us/1000000.
Monotonic seconds are us/1000000 without rounding. The clock does not reset
after a restart.

## Events and replies

A regular event has exactly `op, node, peer, us, frame`. Only `rx` carries a
nonempty frame. The assignment is fixed. Router 7 has ports to 4 and 13.
Router 13 has ports to 7 and 19. In each pair the first port points
towards 1 and the second towards 2. The peer number identifies a local port.

- `boot` uses peer 0. On initial boot save both local test keys and the
  checkpoint privately. On a subsequent boot start a fresh process in
  the same directory, require the original keys, check the exact saved
  checkpoint and restore no other state. Stop on missing or inconsistent
  storage. Initialize empty sessions, sequence state, attempts and routes.
- `hello` asks for a fresh HELLO on the specified port.
- `rx` is one full Ethernet frame delivered on that port. Check its
  source MAC and the registered peer before acting.
- The exceptional `halt` event contains only `op, node, us`. The controller
  stops its own assigned child without prior notice, waits for OS confirmation
  of SIGKILL and replies with exactly `true` followed by LF. The router does
  not receive this command. Stop the trial if the exit cannot be confirmed.
  Require the last observed local state to be ready and idle, with no pending
  handshake or queued output, both at halt and at clean final exit.
  The scheduled halt is at 13600000 us. At 20100500 us require a new
  process ID and the same two public keys before continuing. These are
  local controller checks. The public file cannot attest an OS exit.

For every regular event return exactly these five fields, at most 4096
bytes including LF. Here is an example of the shape.

```json
{"Ready":false,"Probes":[13],"Disposition":"","Code":"","Frames":[]}
```

- `Ready` means every configured link has a session and none is provisional.
- `Probes` is the set of peers needing a HELLO at the next local discovery
  timer, with no duplicates. Report the **post-event** state, including
  after sending HELLO. An unanswered outgoing HELLO remains eligible.
  On the initial boot include a peer exactly when this node is the
  preferred initiator and the link is empty. On every subsequent boot
  use `provisional || (empty && !answered)` for the whole generation,
  even after readiness. Empty means no installed session. Start with
  answered false and set it on sending CHALLENGE as the nonpreferred
  recovering node.
- `Frames` is empty or contains one object with `Peer` (target number)
  and `Frame` (hex Ethernet bytes, 14 to 1514 bytes before hex encoding).
- `Disposition` and `Code` are normally empty strings. A nonempty
  disposition is allowed only on receive without output. Use `prefer`
  for a suppressed crossed challenge, `hold` for a valid ordinary route
  withheld during recovery, `superseded` for an authenticated answer
  outside the current attempt, and `reject` only for the refusals below.
  Only `reject` has a nonempty code.

## Wire and recovery rules

Use the supplied `wire-format.json` layouts, signing inputs, domains,
validation order and semantics, and `parameters.json` constants. Hash
with SHA-256 and sign with pure Ed25519. The frame_len field counts the BCP
frame including its header, excluding Ethernet. Send HELLO to broadcast
on its target port, other frames to the peer's MAC. Use EtherType 0x88b5
without padding, VLAN or FCS. Do not decrypt endpoint traffic.

1. On first boot initiate only on empty links where the local node has
   more neighbours, or equal degree and smaller NFT. Count both directions
   as one neighbour. Initial discovery is at age 100000 microseconds.
   A recovering node probes all ports at age 400000 microseconds before
   any queued input. Later timers are 3200000 microseconds apart. The
   queue supplies timer events from the reported probe set.
2. Use fresh 32-byte nonces. Send a CHALLENGE on an admitted HELLO.
   The transcript uses the registered roles, MACs, epochs, both nonces,
   checkpoint and fixed expiry 2000000200. A preferred recovering router
   with no active session suppresses that challenge on a crossed HELLO
   and preserves its own attempt. A recovering nonpreferred responder
   that sends a challenge leaves retries on that port to the initiator.
3. Keep one outstanding attempt per port. An actual HELLO replaces the
   slot with expected CHALLENGE and the sent nonce. A sent CHALLENGE
   replaces it with expected CONFIRM and that session ID. Keep the active
   link while waiting. Require the exact peer, port, reply type and binding
   after ordinary signature and transcript checks. Send CONFIRM on a
   matching CHALLENGE. On sending or accepting CONFIRM install that
   session, retire the pending slot and old session, clear the old receive
   floor, and reset the send sequence. The first sequenced transmission
   on each new session uses 1.
4. A recovering initiator sending CONFIRM marks that link provisional.
   Include provisional ports and unanswered empty ports in its probe set.
   On accepting a CONFIRM while recovering or replacing an existing
   session, return a signed ROUTE immediately. Its path contains only the
   local node. Use sequence 1, fresh nonce, current UTC and lifetime
   2 seconds. Accepting a valid ROUTE on this exact session releases the
   provisional link. Consume the short return locally. An ordinary
   announcement also releases the link. If still unready, withhold that
   ordinary announcement without later reuse.
5. On each accepted ordinary ROUTE, when ready, prepend the local node
   and its directed edge to the advertising peer. Keep suffix signatures,
   nonce, checkpoint, issue time and expiry. Add the new node signature
   and sign the outgoing link. Export announcements for 1 towards 2 and
   announcements for 2 towards 1. Normal lifetime is 30 seconds. On
   admitted DATA or RECEIPT advance the hop index, preserve all immutable
   bytes and header, and sign a fresh hop for the next registered peer.
   Outgoing ROUTE, DATA and RECEIPT share the session's send counter.
6. Apply the ingress control budget to kinds 1 through 4, starting at
   32 credits, restoring 16 per second up to 32 and charging one per
   arrival. A HELLO less than one second after the last accepted one
   anywhere on this node is refused with `POLICY_DENIED`. While recovering
   on an empty or provisional port, reject a ROUTE from the previous
   session with `AUTH_FAILED`. Any other unanticipated error ends the
   trial. Omitted frames never reach the participant.

This exercise measures the supplied schedules only. Evidence of matching
observable traffic does not establish internal validation, physical timing,
storage durability or independent authorship.
