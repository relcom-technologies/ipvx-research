# ROUTE-009 · Two paths and a missing acknowledgement

Supply four two-port routers, two on each path. The offline queue
runs the endpoints and eight other relays. Use `PORT.md` and
`NOTES.md` for JSON lines, the registry, clock and wire rules.
The assignments, greeting, schedule, stop procedure and final
message below replace the corresponding instructions in those files.

## Select the routers

In `registry.json`, enumerate simple seven-hop paths from 1 to 2
using active edges in both directions. Group them by first hop,
3 for the primary and 23 for the backup. Within each group, sort
the node sequences lexicographically by numeric node ID. Number
the paths from 0 to 5. For first hop `b` and index `k` the path is

```text
[1, b, b+1+floor(k/2), b+4+k, b+10+k, b+16+floor(k/2), b+19, 2]
```

Let `p` be primary path `i` and `s` backup path `j`. Use zero-based
positions. The assignment order is `[p[3],p[4],s[3],s[4]]`. At each
router, order its two neighbours by increasing ID. The first port
leads towards 1. Count neighbours in the full registry, counting
each pair of directed edges once. The node with more neighbours
initiates discovery. For equal counts the lower ID initiates.

Use the same build at every position your implementation fills.
For a mixed run with WebAssembly, JavaScript and Go numbered 0, 1
and 2 respectively, the four assignments use `[j, i+j, i, i+2*j]`
modulo 3. Keep assignments fixed across modes. In two further
series add the same rotation, first 1 then 2, to all four indices
before reducing modulo 3. This changes every process implementation
while keeping each path and mode fixed. For a single implementation
use all four positions with that implementation.

## Run the queue

Freeze your source revision, build and environment first. Extract
the packages separately and verify each `SHA256SUMS.txt`. Use
Python 3.13 with the pinned BCP dependencies. From the queue
package root, have your controller start the local queue with
these arguments and connect its pipes as in `PORT.md`.

```sh
python3 -IB experiments/route-009/path_queue.py PRIMARY BACKUP MODE NEW_RECORDING
```

Use `i` and `j` for `PRIMARY` and `BACKUP`. Visit pairs in
lexicographic order, running `steady`, `data`, then `receipt` for
each. Use a new file per trial. Start four separate local child
processes with fresh directories and test keys for every trial.
Keep the mode, other private keys and future events out of each
router's inputs. Keep the exercise offline.

Check the greeting for schema `IPvX/ROUTE-009/paths/1`, the ordered
`nodes` array above and the registry `profile`. Return all four
public key pairs in one object keyed by decimal node ID strings.
Check the returned roster and derive the checkpoint with all 42
registrations. Process events in input order, including ties.
Use the five regular reply fields from `PORT.md`. Report post-event
state. Both `Disposition` and `Code` stay empty on these schedules.

## Follow the event clock

Times are microseconds. Write each path as `[a,b,c,d,e,f,g,h]`.

- At 0, expect one `boot` per router in assignment order.
- At 100000, the primary starts b→a, b→c, c→d, d→e, g→f and g→h.
  The backup then starts b→c, c→d, d→e and g→f. Only d→e on each
  path uses a `hello` event at your routers. Wait for the queue
  to deliver every `rx`. Never fire a timer yourself.
- At 1250000, the backup starts b→a and g→h. Then f→e starts
  on the primary and finally on the backup. This spacing keeps
  successive HELLOs to the same receiver at least a second apart.
- At 1500000, signed routes propagate both ways on the primary,
  then both ways on the backup. At 2000000, each endpoint sends
  block 0 over the primary, node 1 first. The object consists of
  blocks 0 through 7 from origin `1 + ((i+j) mod 2)`.
- At 2250000, the origin sends block 1. In `steady` all four
  routers continue. In `data` the primary's central DATA receiver
  stops. In `receipt` its central RECEIPT receiver stops instead.
  The sender has already emitted the frame and consumed its sequence
  number. The queue omits delivery to the stopped receiver.
- At 3250000, a missing receipt triggers one retry over the disjoint
  backup with the same logical message and fresh packet material.
  The endpoints retain both first hops. The sender learns of the
  omission only through the receipt deadline. Blocks 2 through 7
  follow at `3250000 + (index-1)*125000`, using the primary in
  `steady` or the confirmed backup during the two-second hold.

## Handle a stop in the controller

The exceptional event has exactly `op` equal to `stop`, `node`
and `us`. Check the expected time and target. For origin 1 the
DATA receiver is `p[4]` and the RECEIPT receiver is `p[3]`.
For origin 2 reverse them. Require the last local state to be ready
and idle. Stop only the corresponding live child of this trial
with SIGKILL. Wait for that child and verify the OS reports death
by SIGKILL before sending exactly `true` followed by LF. Fail on
any mismatch. Never forward this event to the router. There is no
restart, `halt` or subsequent event for that child.

## Keep the evidence

The final object contains `done` set to true, `mode`, `frames`,
`exchanges`, `duplicates`, `size`, `content`, `evidence` and `choices`.
The four `choices` are ordered node arrays from the origin. They
record an ordinary selection at 3250000 and the next request's
route at 5249999, 5250000 and 5250001, without sending it.
These local observations are outside the Ethernet recording. Frames
count transmissions, including an omitted delivery. Exchanges count
logical requests with receipts. Duplicates count repeated request
deliveries at the receiving endpoint. Check the mode and object
size. The `content` field is SHA-256 of the reconstructed 1664-byte
object. Check `evidence` against SHA-256 of the exact recording
including its final LF. Send no reply. Require EOF, queue exit zero
and clean exits from all remaining routers while ready and idle.

Keep first outcomes, failures and local process observations.
Give the reviewer only unchanged recordings and their digests.
From the separate review package root, check one recording at a time.

```sh
python3 -IB experiments/route-009/path_review.py FILE
```

Public replay checks signed frames, path choices, unchanged encrypted
bytes and the recorded schedule, including any omitted receive time
of `-1`. Only the live endpoints check plaintext, duplicate delivery
and application writes. Only the local controller observes process
exits. Model time gives no measurement of physical network recovery.
