# IPvX ROUTE-009 · Per-node registry updates

An offline decision exercise for a device implementer. Use a language
of your choice. Implement from this text and cases.txt. Preserve the
first answer and its hash, source revision, target, toolchain and limits
before looking at the comparison. Return data only. Do not send traffic.
This experimental exercise grants no network or publication rights.

## Local clock and permissions

There are 14 active participants. The primary path from node 1 to 2
is (1, 3, 4, 8, 14, 19, 22, 2). The backup is (1, 23, 24, 28, 34, 39,
42, 2). Reverse each for origin 2. Call these oriented paths P and B.
There are two directional permissions, one from 1 to 2 and one from
2 to 1. Initially both are active for all hops of the respective
paths. All registrations and grants in the packet snapshot stay fixed.
Each participant installs exactly one trusted update to its local
latest view. The installation precedes all application decisions at
the same time, including a receive. There are four changes.

* enroll registers an unrelated node. Both permissions stay active.
* unused removes a link outside both permissions. Both stay active.
* forward withdraws the 1 to 2 permission for the entire path.
* reverse withdraws the 2 to 1 permission for the entire path.

Forward and reverse refer to the fixed node numbers, regardless of
which node sent the request. Before its own installation each participant
uses the initial view. All other checks succeed. The active path after
renewal is P. The backup has no renewed announcement. The state changes
do not affect the control announcements.

## One request

T is 6,750,000 microseconds. Tick i occurs at T + 10,000 times i.
Process the following decisions at the specified local nodes in order.
An accepted receive at a relay sends the next hop immediately. Each
hop takes 10,000 microseconds. Count a sent frame even if its receiver
declines it. Stop at the first refusal. No retries or alternative paths.

| Tick | Participant | Check | If permission is absent |
| --- | --- | --- | --- |
| 0 | P[0] | Both directions before starting a pending request | unsent |
| 1 through 7 | P[i] | DATA permission from P[0] to P[7] | data-stop |
| 8 | P[7] | Permission to start the receipt from P[7] to P[0] | no-return |
| 9 through 15 | P[15-i] | RECEIPT permission from P[7] to P[0] | receipt-stop |

A successful tick 7 commits one delivery at the recipient. A successful
tick 15 confirms the request at the sender. These are separate events.
Only a confirmed exchange has result confirmed. The other results
describe observations across the lab. A real sender cannot infer a
remote refusal or delivery from a missing receipt.

## Exact files

ASCII, single spaces, LF after each line. Inputs are well formed. Each
row describes an independent request with an empty journal. Fields are

```text
id origin change t1 t2 t3 t4 t8 t14 t19 t22 t23 t24 t28 t34 t39 t42
```

All times are decimal absolute microseconds. Column tn means node n's
installation time. IDs are decimal from 1. Output one line per row
in input order, no headings. Fields are

```text
id result stop_tick stop_node data_frames receipt_frames delivered confirmed
```

Use the result names above. Use decimal integers without leading zeros.
On success use 16 for stop_tick and 0 for stop_node. On refusal use
the failed check's tick and node. Count application frames only.
The final two fields are 0 or 1. No hashes or commentary on stdout.

## Scope

This checks the interpretation of trusted per-node update times under
a fixed path and delivery schedule. It does not check the source of
those times, consensus, packet validation, keys, route selection or
persistence. Document any other inputs or source material consulted.
