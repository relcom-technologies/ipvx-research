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

## First result and plan for the role exchanges

The [first local series](path-first.json) at
`dff95d77f188d7646b4820c2a826b94647e30fc9` completed all 108 trials.
The single 246,601-byte image built with Zig 0.14.1 from
`9c1c5ca06deb057dfd17b05079f5f36bb7da82a3` had SHA-256
`558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a`.
The raw summary had SHA-256
`f08d0df4ece0290a45e00293af23103187a97170b985561ce83239e0b57007a3`.
All 972 exchanges completed, counting each logical message once.
The controller observed 72 SIGKILL exits and 360 clean exits.
The receivers classified 36 repeated deliveries as DUPLICATE,
all after an omitted receipt. Every reconstructed object matched
the original. Public replay checked 21,708 transmissions. The
previous 18 transit trials also passed on their own guest after
sharing the channel and reader code.

In this first series the check of ordinary path selection at
3,250,000 came from the offline replay. The live sender queried
only its retry policy at expiry. The last actual block was sent
750,000 microseconds into the two-second hold. No packet shows
what the sender would do once that hold expires.

Before repeating, rotate all four implementation indices by one,
then by two modulo three. Keep the same paths, direction, mode,
packet schedule and normalization. Each slot in each scenario
should now see all three implementations across the three series.
Require the same public and controller digests as the original,
the same content and process outcomes, fresh keys and new raw
hashes. Count all nine ordered pairs on each path separately.
For the live sender also ask for its ordinary selection at the
deadline. Expect the primary in every mode. After the last block,
query the next choice without sending anything at 5,249,999,
5,250,000 and 5,250,001. In a stop trial expect backup, primary,
primary. In steady expect the primary throughout. At the exact
boundary the old signed route is still recent. A primary choice
at that point would say nothing about the relay having recovered.

Use an extracted reviewer on all series. Check separately that
it refuses an altered receive marker, a changed signature on the
omitted send, a missing frame and an inconsistent assignment on
copies of public records. Preserve both loss kinds. These are
controls on fixture consistency. No device receives such inputs.

## Role exchange results and the next request

The two [rotations](path-rotations.json) at
`423bcf064b1555fd3dcdf44630431d3611247337` matched the initial
108 ordered cases exactly on the normalized frame histories, readiness
and content digests. The separate replay matched all 324 records
and refused all 24 control copies. No public key repeated among
27,216 test keys. The two local Wasm builds matched byte for byte.
All 50 local tests passed. Each series covered all nine ordered
implementation pairs four times per path per mode.

In each rotation all 72 stop cases selected the still unavailable
primary in the ordinary comparison at 3.25 seconds. The actual
retry used the disjoint path. Selection of the next message used
the backup at 5,249,999 microseconds and the old primary at 5,250,000
and 5,250,001. No such message was sent in these trials. The observed
choice is consistent with the end of the hold and the five-second
local route cache. At 5.25 seconds the failed path's announcement
from 1.5 seconds can still be selected.

## Follow-up procedure before sending the next block

On path pairs (0,0) and (1,0), use all three rotations for each
of three cases below. Continue the data-loss schedule beyond its
last selection, in the same processes and with both first hops.
The initial block 1 omission and backup confirmation are unchanged.
Send block 8 at 5,250,002. Use only a local candidate policy.
Leave BCP and the original ROUTE-004 flow unchanged.

- **timer** uses the original flow. Expect the same stopped child
  to miss another DATA, followed by one retry through the backup
  at 6,250,002 and delivery. Expect 218 transmissions.
- **retain** keeps the original minimum hold. After that, allow
  a return to the exact failed path only with a currently admitted
  announcement issued strictly later than the confirmed backup
  receipt from that same destination. Match the first-hop session,
  nodes and edges. Otherwise ask for a disjoint path through the
  usual authorized selector. Expect an immediate backup exchange
  and 214 transmissions. This is a conservative freshness hint.
- **refresh** uses the same candidate, with a transient omission at
  the first loss instead of a process stop. Expect block 8 on the
  backup. At 5,375,000 propagate fresh signed announcements along
  the primary both ways. Expect block 9 and its receipt on the
  primary at 5,500,000 and 242 transmissions.

At 6,500,001 both original announcements have aged out. Require no
authorized route in the two stop cases, and only the refreshed path
in the transient case. Expect 18 trials, 186 completed exchanges,
4,044 transmissions, 24 omitted deliveries, twelve stopped processes
and 60 clean exits. Use fresh keys and verify packet and receipt
bytes, journal and published frame order. The endpoint must not
receive the omitted node or scenario as a liveness signal.

A newer signed issue time is a policy input. It cannot prove present
bidirectional connectivity. A clock correction or coarse issue times
can postpone failback. The transient case only omits one transmission.
A rebooted device recovering its state is outside this comparison.

## Follow-up result and reproduction

At `51d304a54ec37cdbbe20977082b8b4d1d1b7d100` the [18 continuations](return-first.json)
matched the predicted 4,044 transmissions and 186 completed exchanges.
In all six timer cases the next DATA reached the same stopped
receiver's input in the queue, where delivery was omitted again.
The backup delivered it on retry one modeled second later. In the
six comparable retain cases it used the backup immediately. The
six transient cases sent block 8 on the backup and block 9 on the
refreshed primary. The queue saw the expected route expiry results
at 6,500,001. These are choices under one test policy and synthetic
clock. No independent administration or hardware was involved.

Rebuild the packages with the continuation reader and exercise the
current queue and the other draft's selector in a temporary combined
tree. Expect the same choices, signed histories after normalization,
delivery digests and process outcomes. Preserve distinct package
identities if dependencies differ. Recheck all stored public records
after extraction. Do not treat a newer advertisement as a guarantee
against another loss.

## Final reproduction on 2026-12-19

At `d2499542301b3a6544124daae5c52f7066e2e60d` all 53 local tests
passed. The [branch packages](README.md#repeat-the-two-path-exercise)
were unpacked in a fresh directory. Their reader verified all 324
two-path recordings together, refused the 24 changed copies and
checked all 18 continuations.

The same code was tested with the other draft at
`71412d6bf2b7e23814b778a9c80b2d49034f2eab` in a temporary combined
tree `de5bc3b386eb4456722563bc7e83b3413e85c1fd`. The exercise archive
was byte-identical. The combined queue and reader included the other
version of ROUTE-001. Their SHA-256 values were
`2e8090979100ea7537b5430efa9954172b941afa96f691288560f1fbac05c4d0`
and `ff60afb57dcb41831c2a228cc996cde121728a56ae4fb3bf0d41e570383b55c1`
respectively.

Each of the three fresh series in this tree completed 972 exchanges
and matched the original normalized comparison
`b3fcd1d79e867eaebfc3d6be3703e830d953842941c42bcc1034d0d1f0d71b5f`.
The 18 fresh continuations matched the recorded comparison
`3597ccc8610f1f6e36e93ded0687312ac91c2f0d86234132c9af541b5988cbe6`.
The same operator ran both builds on one computer. These repetitions
are excluded from the initial counts.
