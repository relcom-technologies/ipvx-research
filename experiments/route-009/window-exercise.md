# ROUTE-009 · Two-port lifetime exercise

## Scope and input

Implement the four local component schedules below with your own
test driver. Read `PORT.md` for the registry, wire rules, initial
and recovering state, events and replies. Use `NOTES.md`,
`parameters.json`, `registry.json` and `wire-format.json`. This
exercise replaces the original queue, controller and halt protocol.
It needs no project service, IP, DNS, accounts, chain or private
network. Use only synthetic keys. Keep the exercise local. No
additional licence or network authorization is granted.

Use a separate fresh 42-node roster per case. Generate 42 Ed25519
and 42 X25519 public keys as described in the port task. Never use
the sample roster for trials. Configure nodes 7 and 13 as two-port
routers. Test code may sign ordinary ROUTE inputs on behalf of
synthetic path members. Give a router only its own private test
material. Supply input one event at a time, with no case label or
future events visible to the device.

Start **every** case with an initial boot of 7 then 13, both at
time 0. Record both. A recovery in this exercise is a new instance
of the same node, using its original identity and checkpoint and
no earlier link state. Record that boot too. A boot always uses peer
0. All times are integer microseconds since the fixed base, strictly
below 200000000. Process calls in the order written, including
when a new instance starts with an earlier timestamp than a call to
another instance. Time is monotonic within each instance.

Trigger only the timers and deliveries listed below. A send appears
in the response to its triggering event. Never create a separate
send row. A withheld frame has no receive row until explicitly
delivered. An ordinary announcement received by 7 uses the signed
path 13–19–22–2. One received by 13 uses 7–4–3–1. Use the specified
session and sequence, fresh nonce, issue time in whole seconds at
creation and lifetime 30 seconds. Only the 7–13 link carries replies.

Two clarifications apply throughout. An admitted HELLO counts for
the node-wide spacing rule even when the response is `prefer`.
An ordinary announcement admitted while the other link is empty
yields `hold` even on the first boot. Each decision produces no
outgoing frame.

## discovery

For i from 0 to 62 let T = 100000 + 3200000 × i. Fire a timer on
7 towards 13 at T. Deliver its HELLO to 13 at T + 100. Keep the
resulting CHALLENGE indexed by i. After the loop use the last T.

- At T + 200, T + 300 and T + 400 deliver replies 0, 61 and 62 to
  7 in that order. Deliver the resulting CONFIRM to 13 at T + 500.
- At T + 600 deliver a separately constructed ordinary sequence-one
  announcement on this session first to 7, then to 13.

## pending and renew

These are separate cases. For i from 0 to 199 let
T = 100000 + 1000000 × i. For i above zero recover 7 at T − 400000.
Fire its timer towards 13 at T. Deliver the HELLO at T + 100 to 13,
then its CHALLENGE at T + 200 to 7. Save this CONFIRM as C[i].

- Only in `pending`, for i from 1 to 198 skip the rest of the
  iteration, except that at i = 20 deliver the saved ordinary
  announcement from i = 0 to 13 at T + 800.
- Only in `pending`, at i = 199 first deliver C[1] and C[198] to
  13 at T + 300 and T + 400 respectively.
- Deliver C[i] to 13 at T + 500. For i above zero deliver its short
  return to 7 at T + 600.
- Deliver an ordinary announcement to 13 on the session of C[i]
  at T + 700 with sequence 1. Only in `pending`, at i = 0 also
  construct and save one with sequence 2 at T + 800. Creating a
  fixture is not a router event.

## crossed

Recover 7 at time 0 after the two initial boots. Initialize the
next timer to 400000. Use 201 iterations in order. For i from 0 to
199 let T = 400000 + 1000000 × i. At i = 200 use T = 199500000.

1. While the next timer is at or before T, fire it on 7 first
   towards 4 and then towards 13. Do not deliver either output.
   Increase the next timer by 3200000 after each pair.
2. Recover 13 at T − 400000. Trigger its timer towards 7 at T.
   Deliver its HELLO to 7 at T. Do not deliver any further frames.

## Answer format

Supply a new directory containing only `discovery.json`,
`pending.json`, `renew.json` and `crossed.json`. Each file is a
compact ASCII JSON array of events in call order, no spaces, BOM,
indentation or final newline. Use decimal integers, lowercase JSON
booleans and literal strings without optional escapes.

An event has exactly this array layout.

```text
[node,"operation",peer,us,input,ready,probes,idle,"disposition","code",outputs]
```

Here the names denote fields. Use operation `boot`, `hello` or
`rx`. Input is null except for the frame description on `rx`.
Report post-event readiness, ascending peer numbers in the probe
array and whether there is no pending attempt on either port and
no reply owed (idle). Use the exact port disposition and code,
including empty strings. Outputs are an array of pairs
`[peer,frame_description]` in send order.

A frame description uses length in bytes including Ethernet and
excluding FCS. Number the session IDs in order of first appearance
within that case, starting at 1. Use the same numbering across
routers, reboots and directions. Visit the input before outputs.

| Frame | Description |
| --- | --- |
| HELLO | `[1,length]` |
| CHALLENGE | `[2,length,session_number,null]` |
| CONFIRM | `[3,length,session_number,null]` |
| ROUTE | `[4,length,session_number,"sequence"]` |

Encode sequence as a decimal **string** with no leading zeroes.
No keys, signatures, raw frames, programs or source files go into
the answer. Keep your revision, environment, trial logs and first
outcomes separately. Freeze answers before obtaining the comparison
package. A match measures only these observable decisions.
