# ROUTE-009 · Returning to a restarted transit router

## Procedure before execution

Baseline `40bebc614e2d97e43dabf8e9d849a095509734f6`.
The [previous comparison](placement-method.md#follow-up-result-and-reproduction)
sent through a surviving router after a temporary omission. Here the
controller must observe a process death and use a new process. Test
whether a path can be used again with the same registered identity,
two entirely new local sessions and fresh destination announcements.
Keep this separate from live admission, device power loss and a decision
to change ROUTE-004. Use the existing experimental FreshReturn on the
originating endpoint. Neither endpoint receives restart notifications.

Use the same 42 synthetic registrations, 14 active participants,
14 links, seven hops per direction and one offline operator. The
four central routers are local children and the other ten actors run
in the isolated queue. Use the [two-path assignments](path-exercise.md)
for primary i from 0 to 5, backup j first i then (i+1) mod 6, DATA
then RECEIPT loss, early then late renewal. Repeat the 48 cases for
each rotation 0, 1, 2 in order. This covers both directions at every
primary, both possible stopped positions on each primary, and all
three implementations at every eligible position. Only the twelve
primary positions restart. Use the unchanged placement image with
SHA-256 `558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a`.

Use monotonic microseconds. Require all initial checks through block 7,
including a single retry, matching journals and one omitted central
delivery. The controller must reap the selected child after SIGKILL.
Use only controller-owned test processes. Keep the four local directories
separate. The worker stores its own synthetic registration and checkpoint.
Never supply a private key to the queue or reviewer.

1. At 5,250,002 require block 8 and its receipt on the backup. At
   5,375,000 boot only the stopped router in its own directory. Require
   a different process, the same public pair and checkpoint, no ready
   ports, and probes due on both links.
2. At 5,775,000 initiate both links from the new process in ascending
   peer order. Deliver the two CHALLENGE frames at 5,775,100 in the
   same order. For each, finish CONFIRM and require an immediate
   single-node ROUTE from the responder on sequence 1 with a two-second
   signed interval. Require the first return to leave one pending port
   and the second to make the router ready. Confirm the matching new
   sessions at both ends and continuity on the other twelve links.
3. At 5,875,000 the origin still has no newer end-to-end announcement.
   Send block 9 and its receipt over the backup. Neither short return
   should prompt an endpoint to change paths.
4. Send fresh full announcements via the primary from 1 then 2 at
   6,000,000 in early cases or 6,750,000 in late cases. At 6,125,000
   require block 10 over the primary in early cases and the backup in
   late cases. At 6,500,001, just after the old advertisements expire,
   query both endpoints without sending. Expect only the primary in
   early cases and NO_AUTHORIZED_ROUTE in late cases.
5. Send block 11 at 6,875,000 over the restored primary and block 1
   in the opposite direction at 7,000,000 over the same links. Require
   both reconstructed objects (2,496 and 416 bytes), every journal
   row, no duplicate writes and clean exit of all four running children.

Expect 292 sends for DATA loss or 299 for RECEIPT loss. Relative to the
initial two-path exercise each case adds eight local discovery sends,
fourteen route sends and five exchanges of fourteen sends. Expect 144
restarts, 576 clean exits, 72 repeated deliveries, 42,552 sends, 2,016
completed exchanges and 12,096 distinct public keys. Freeze the first
series, including any unexpected outcome, before changing the procedure
or repeating. Compare normalized histories, raw recording identities
and the extracted public reviewer. The reviewer can check signed
Ethernet sends and admitted paths. It cannot certify who ran the
devices, process lifetimes, actual storage durability or plaintext.

Account for bytes at each hop using the full recorded frame length,
including each omitted send once. Exclude FCS, preamble and physical
timing. Expect 15,204 bytes for the initial handshakes, 23,240 for
initial announcements and 20,930 per full exchange. Relative to steady
operation an omitted fourth DATA send costs 6,056 extra bytes. A missed
fourth RECEIPT send costs 16,502. After these losses expect 2,172 more
bytes of handshakes, 796 for the two short returns, 11,620 for fresh
announcements and 104,650 for the five extra exchanges. These arithmetic
predictions use the existing two-path recordings. No reboot trial
contributed to the estimates.

## Mixed run and next comparison

The [first mixed series](rejoin-first.json) at
`b9da2d6fc4764f3f66528a6d3be8c37d3bad2eae` completed all 144 trials.
Every implementation restarted 48 times. The controllers observed
144 exits by SIGKILL and 576 clean exits. All four live workers
reached readiness. Each restarted worker needed both signed local
returns. All 2,016 exchanges completed with 72 duplicate deliveries
after missed receipts and no repeated application write. Every
early case retained the primary at 6,500,001. In all 72 late cases
neither endpoint could select a route at that time. All cases sent
the final two exchanges via the recovered primary in opposite directions.

Public replay in the extracted package verified 42,552 sends with
51,455,664 recorded bytes and one omitted receive per case. The three
rotations matched on public traces and declared controller outcomes.
For each rotation the manifest is SHA-256 of lines of the form
`HEX  NAME.json` with two spaces, LF and lexicographic filename order.
Use the exact measured.json digest for the first captures. Randomized
repetitions have different raw digests.

Next use the same scheduled queue with only one implementation at
all four positions. First WebAssembly, then JavaScript, then Go. Give
the supplier reader 48 public recordings per implementation without
a controller report or rotation prefix. Before each trial verify the
build, keep the first outcomes and require new test keys across all
288 cases. Expect the same normalized 48-case public and controller
digests as the mixed runs. Expect each 48-case group to have 48
restarts, 192 clean exits, 24 repeated deliveries, 672 completed
exchanges, 14,184 sends, 17,151,888 bytes and 4,032 public keys.
Use separate controller summaries to compare live observations.
Keep all source changes to the task wording, queue and reader distinct
by package hash. Preserve earlier versions. A single team exercises
the supplier procedure. Other manufacturers still have to reproduce it.

## Supplier results and reproduction

At `31d59c14959319c9125256a2951c8c303ff003cd` each
[separate implementation](rejoin-single.json) completed all 48 cases.
Each supplier directory contained exactly 48 raw public recordings.
The additional manifests use the same filename and LF convention as
the first three. The project keeps the controller summaries outside
these directories. The extracted reader matched all six sets on the
normalized public digest. With the local declarations supplied
separately their digests also matched. All 24,192 public keys were
distinct. The procedure, queue and reader for the original mixed run
remain available at its pinned revision. For this comparison the
exercise clarifies filenames, readiness and which sender uses the
candidate. The queue instructions changed, the executable queue
did not. The later reader also checks the combined inventory.

Rebuild and repeat the six sets using the latest controller and a
combined tree with the other draft. Require the same normalized
public and controller results, fresh recording manifests and different
raw local summaries. Run the existing placement suite and compare the
original and repeated identities separately. Keep the two package
versions distinct if the dependency on the selector changed. These
are repeatability checks, excluded from the first 288 cases.

## Combined repetition on 2026-12-19

At `996fb70ca45cbd58c0369f81952df7903af09daa` the experiment was
repeated with `ff310e169826b8a0610f5329984146d8de051a88` in a temporary
combined source tree `c14c8bdd0798ac3a319e9e42d3742bfc93240ede`. The
same locally built placement image was used. The exercise digest stayed
unchanged. The combined queue had SHA-256
`21e2adc9c2539c5455246be4c4f073e3ce86ca27907cfa75ba0a79dfb4e3f2bb`
and the reader
`f7e9b42aee08b3ff847851da4cb8e09b0591204bfcc6d874b2340fca96b97a42`.
Both include the other draft's selector. The repeated six sets matched
the [combined observations](rejoin-single.json) on the normalized
digests, key counts, exchanges, frames, losses and bytes. All six
recording manifests and the four local summary digests changed.
The original recordings also passed after fresh extraction, including
the check of a supplier folder alone. All 58 local ROUTE-009 tests
passed. The repeat used the same operator and platform.
