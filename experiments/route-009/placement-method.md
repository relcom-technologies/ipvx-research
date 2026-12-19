# ROUTE-009 · Moving a two-port router between disjoint paths

## Inventory before the process trial

At `5592e1803d94bd07eb96dbbff3180d51d3e97768`, the activation
example booted only nodes 7 and 13. For the [static inventory](placements.json)
the [enumerator](placements.py) used only registry.json from the
transit task, archive SHA-256
`c05439cd2bed81526830610ced13eac6f27b93779f61e72929f1d5472c1685e6`.
Exclude endpoints. Order the ports of each two-neighbour router by
neighbour number. Prefer the side of greater degree for initial
discovery, with lower node number breaking ties. Expect 24 eligible
positions, twelve distinct pairs and 36 unordered combinations of
routes with no shared transit node. The original enumeration matched
all three counts. The [cross-check](check_inventory.py) agreed on the
checkpoint, discovery sets and all 48 BCP authorization decisions
for twelve routes, both directions and both traffic classes. These
are candidate placements. None of these calculations sent traffic.

## Procedure before live local processes

Keep the previous active build and transit results separately.
For the new experiment use one new Wasm image for all positions,
one JavaScript implementation and one Go executable. Derive
neighbours from the same authorized public graph. The original
Python endpoints and eight other relays run in an offline queue.
Launch four separate two-port processes per trial, two on each
path. Use new directories and test keys for every process, one
unchanged synthetic registry of 42 nodes per trial and no network
access. Never execute submitted code.

Take primary row i and backup row 6+j of the inventory, i,j in
0 through 5 in lexicographic order. The primary has lower cost.
Both paths use seven hops and share only nodes 1 and 2. At the
four central positions in path order use indices j, i+j, i, i+2j
modulo three into WebAssembly, JavaScript and Go. Keep assignments
fixed across the three trials of each pair. Expect all nine ordered
implementation pairs on each path and all three implementations in
every eligible position. Run steady, data loss and receipt loss in
that order. Use the same monotonic microsecond schedule in all modes.

1. Open seven links on each path. For each path a,b,c,d,e,f,g,h,
   initiate b→a, b→c, c→d, d→e, g→f and g→h at 100,000, primary
   first. Then initiate f→e on each path at 1,250,000. At 1,500,000
   propagate signed advertisements along the primary in both directions
   then along the backup in both directions. Each endpoint keeps
   both first hops available throughout, including after a stop.
2. At 2,000,000 complete one exchange from each end over the cheapest
   path, node 1 first. Use message index 0. For the rest of the trial
   use origin 1 + ((i+j) mod 2). Its indices 0 through 7 comprise a
   1,664-byte test object. Each logical request has a 208-byte payload
   and a phase-two receipt carrying its digest.
3. At 2,250,000 send block 1. In data mode stop and reap the receiver
   of the central DATA transmission on the primary after its sender
   produced the frame and before its delivery. In receipt mode do so
   on the central return instead. Require a SIGKILL exit from that
   specific child and no subsequent calls to it. Mark the sole omitted
   delivery by receive time -1. No process stops in steady mode.
4. Use the [ROUTE-004 flow](../route-004/retry.py) with all first
   hops and no indication of the failed device. At 3,250,000 the
   ordinary choice must still be the original path. If block 1
   has no receipt, retry once at this deadline, excluding all
   original transit nodes. Require fresh packet material and the
   same logical message. Require a NEW delivery after lost DATA,
   a DUPLICATE delivery after a lost receipt and exactly one
   application write per index. Independently authorize the reverse
   receipt path at the responder. Check receipt bytes and journal.
5. Send indices 2 through 7 at 3,250,000 + (index−1) × 125,000.
   Expect the primary in steady mode and the confirmed alternate
   during the two-second hold in both stop modes. Verify exact
   reconstructed bytes, digest and all nine completed receipts.
   Close and reap every surviving router. Compare the public
   signatures, path choices, times and unchanged encrypted bytes
   with a separate offline replay after all processes exit.

Expect 196 transmissions in steady mode, 200 after one omitted DATA
and 207 after one omitted RECEIPT. Across 108 trials expect 972
logical exchanges, 72 stopped and 360 normally closed routers,
36 duplicate deliveries and 9,072 distinct public keys. Freeze
the first measurements, including the first unexpected outcome,
before amending the implementation or repeating. Separate build
or controller failures from protocol observations.

This measures local processes and modeled time. The queue sees a
stop but the flow learns only of missing confirmation. An external
reviewer sees reported omissions, encrypted bytes and schedule.
It cannot recover plaintext or establish independent ownership,
process exits, elapsed physical time, real network failover or
the billion-byte acceptance exercise.

## Timing correction during review before execution

The HELLO spacing applies per receiving node, including each endpoint.
The original schedule above would send two HELLOs to the same endpoint
in one tick. Keep the primary six starts at 100,000, then only b→c,
c→d, d→e and g→f on the backup at that tick. At 1,250,000 initiate
backup b→a and g→h, then f→e on primary and backup in that order.
There have been no live trials of the original ordering. The times of
all data, announcements and confirmations of delivery remain unchanged.
