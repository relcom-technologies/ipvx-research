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
