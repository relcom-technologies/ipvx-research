# ROUTE-009 two-port session exercise v1

Implement the local session transition below for a router with two
configured Ethernet ports. Process a single ordered stream, including
resets for different devices. Keep all state local to the current
device. Do not query a network or use production credentials.

## Scope of the interface

An enclosing stack has already associated each accepted event with its
peer, port and direction. It checks signatures, identity, registry,
transcript where applicable, time, admission budgets and route policy.
A successful send is reported once. An input may be authentic yet refer
to an older attempt or session. Handling that distinction is part of
this exercise. Never apply the trusted event interface directly to
unverified traffic. An upstream refusal cannot modify any local state.
A match in this exercise is insufficient for network admission.

## Input and output

All integers are unsigned big-endian. The first 32 bytes of task.bin
are SHA-256 of the exact bytes of START.md followed by task.bin from
offset 32. Copy this identifier to the start of answer.bin. The next
32 input bytes are the fixed BCP 0.2 profile. Then read to EOF. Each
record is one octet operation, one octet argument, two octets length
and exactly that many complete Ethernet bytes (no FCS). Maximum length
is 1514. No padding or trailing data. The first operation is a reset.
Use the accompanying wire-format.json for frame layouts. Kinds 1–6
are HELLO, CHALLENGE, CONFIRM, ROUTE, DATA and RECEIPT. No ERROR frames
are scheduled. Only the two transit positions 7 and 13 are used.
The supplied sequence is a local event history, not a network driver.

| Op | Argument and event |
| --- | --- |
| 0 | Initial boot. Argument is a preferred-port mask from 0 to 3, length zero. |
| 1 | Recovery boot. Same arguments. Forget all volatile state, including any owed transmission. |
| 2 | Present a checked incoming frame on port 0 or 1. |
| 3 | Commit a successful outgoing transmission on port 0 or 1. |
| 4 | An earlier validation step refused this frame. Always return 0. |

Return 201 bytes after every event, including refusals. Each field
below is one octet unless it has an explicit size. All offsets are
zero-based. All state is **after** the event.

| Offset | Meaning |
| ---: | --- |
| 0 | Decision code below |
| 1 | Ready, 0 or 1 |
| 2 | Probe mask. Bit i is 1 if port i may initiate the next probe. |
| 3 | Owed transmission kind, 2, 3 or 4. Zero if none. |
| 4 | Port of the owed transmission, zero if none |
| 5 | 32-byte binding of the owed transmission, zero-filled if none |
| 37 | State of port 0, 82 bytes |
| 119 | State of port 1, 82 bytes |

Each port contains the expected reply kind (0, 2 or 3), its 32-byte
binding, a 32-byte installed session ID, a flags octet and two 8-byte
counters in order, last sent then last received. Unused fields are
zero. Flags use bit 0 for installed, bit 1 for provisional and bit 2
for answered. Other bits are zero.

## Decisions and transitions

Serialize all operations. A reset always succeeds, clears both ports
and any owed transmission, and saves the supplied preferences and
boot mode until the next reset. Neither a pending attempt nor an owed
transmission by itself changes readiness. A port is ready when installed
and not provisional. Both ports must be ready for the device to be ready.
On initial boot probe preferred empty ports only. On recovery probe
provisional ports and empty ports that have not answered. Empty means
no installed session. A pending attempt alone does not stop retries.

Return 1 on normal success, including resets. Use 0 for all other
refusals without a more specific code, including an out-of-range port,
structural decode failure, wrong profile or an unexpected operation.
Decisions 0, 2, 3, 4 and 6 leave every field unchanged. Except for
reset, if a transmission is owed only the exact corresponding send
on its port may succeed. Anything else returns 0. An unscheduled
CHALLENGE, CONFIRM or short ROUTE transmission also returns 0.
Check the obligation before the sequence. For an otherwise matching
short ROUTE check the general sequence rule before requiring sequence
1. A strictly increasing incoming short return above 1 fails with 0.

- On sending HELLO require probe eligibility. Expect CHALLENGE on
  that port bound to this HELLO's initiator nonce. Replace only the
  pending slot. On receiving HELLO during recovery on a preferred
  empty port return 6 (crossed HELLO suppressed). Otherwise owe a
  CHALLENGE bound to the received nonce.
- On sending the owed CHALLENGE require its echoed initiator nonce.
  Expect CONFIRM bound to its session ID. Mark answered on a recovering
  nonpreferred port. This flag lasts until reset.
- On receiving CHALLENGE or CONFIRM require the expected kind and
  binding on this port. Compare all 32 bytes, using the echoed initiator
  nonce for CHALLENGE and the session ID for CONFIRM. Otherwise return
  2 (superseded). A matching CHALLENGE creates an obligation to send
  CONFIRM bound to its session ID. Keep the pending slot until send.
  Check both its echoed initiator nonce and the owed ID on that send.
- Install on sending that CONFIRM or accepting the matching incoming
  CONFIRM. Replace the old session, discard the pending slot and reset
  both sequence counters on this port only. A sent CONFIRM makes the
  new session provisional exactly on recovery. A received CONFIRM
  installs without provisional status. If it replaces an installed
  session or the boot was a recovery, owe a short ROUTE on this session.
  A successful owed send clears its obligation.
- For ROUTE, DATA and RECEIPT require the currently installed session
  on this port, otherwise return 3. Require an outgoing sequence exactly
  one greater than last sent without wrapping, or an incoming sequence
  strictly greater than last received. Otherwise return 4. Do these
  checks before readiness. Only successful actions consume a sequence.
- On these two transit positions the only one-node ROUTE is a short
  return. The enclosing stack checks its lifetime and origin. Require
  sequence 1. Send one only when owed, even if unready. Receive one
  only on a provisional link. A valid incoming ROUTE, short or ordinary,
  clears provisional status on its port. Consume a short return locally
  with code 7. Hold an ordinary arrival without exporting it if still
  unready, code 5. Both 5 and 7 advance the receive counter. If an
  ordinary arrival made the device ready, return 1 immediately.
- Require device readiness for all ordinary ROUTE sends and all DATA
  and RECEIPT events. Refuse with 0 otherwise. Selecting paths, issuing
  signatures and matching forwarded payloads are outside the interface.

Provide only answer.bin and a description of the source revision, build,
platform and first result. Keep the original result separately if you
make a correction. The template uses 255 for every unanswered byte.
