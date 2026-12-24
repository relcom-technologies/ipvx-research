# STREAM-014 · From local path choice to file recovery

Can a pre-authorized second path survive simulated loss of a whole
transit site when an endpoint has read an actual file and the original
grant expires before a retry? This offline test combines
[STREAM-013](../stream-013/plan.md), [IXO3](../stream-006/opening.md),
[IXB2](../stream-002/README.md) and [two elapsed endpoint clocks](../stream-012/plan.md).
It does not authorize activity on any external host.

## Conditions fixed before running

Use the 42 public actors, 52 bidirectional links and two disjoint
branches of [ROUTE-003](../route-003/README.md). Place nodes 1 and
23–32 in logical site A, 2 and 33–42 in B, and 3–22 in C. One host,
private pipes and an in-memory BCP model stand in for all three sites.
Only public input bytes and public test identities may enter a trace.
No IP connection, device, registry, DNS, VM, external credential or
change to a host interface is required.

Use a 43,520-byte public file, with distinct bytes for each sender.
The sender gets a private regular file named `input`. The receiver
gets only the manifest and lane material. It writes `received` and
checks the file digest. Verify both disk files after the processes
exit. Initialize the workers only after checking the two actual
receipts and all four content keys. Bind each relay to its route,
neighbour sessions and immutable request context. No fixture label
may generate a substitute path, context or key. Use fresh sessions
and keys in each trial. The BCP test identities are public, so
anyone can recover these ephemeral keys from the captured requests.

Run Python node 2 to Go node 1, then Go node 1 to Python node 2.
In each direction run these two cases in order.

| Case | Local rule change in the initial synthetic view | Loss just before the first crossing |
| --- | --- | --- |
| prefix7 | Restrict branch 3 route 0 for bulk DATA and branch 23 route 0 for the longer reply | DATA at file offset 29,440 |
| final | Apply those limits to routes 0 and 1 of the respective branches | First final digest ACK |

On the unique middle edge set the forward DATA limit to 1,307
bytes on branch 3 and the reverse receipt limit to 185 bytes on
branch 23. Keep all other values and the original route advertisements
procedure. The source must choose among all advertised routes.
Independently predict route 1 on each branch for prefix7 and route 2
for final, and check these after selection. Both receipts must
return over the selected sessions. The fixed branch numbers are
test expectations only.

## Procedure and stop conditions

1. Use synthetic time for BCP discovery and the two openings. After
   worker initialization, advance BCP time with the same elapsed
   observer as the link taps. Start the receiver and sender via
   separate signals and keep their input pipes open. The initial
   grant on each path is 4,000,000 microseconds. Require an initial
   local recheck before release.
2. On the specified DATA or ACK submission, remove every link touching
   C in the control and forwarding model. Count the dropped submission
   separately from ingress. No byte on that path may cross the cut.
   The 22 remaining nodes have 26 links and six advertised paths.
   The original primary refresh and a new disjoint pair must both be
   refused. Never supply a failure notification or switch command to
   the sender.
3. In prefix7 let the sender recover on its original grant. In final
   start a refresh at 2.5 seconds, within 150 ms. Verify fourteen
   just-in-time signed advertisements over the existing alternate and
   the exact forward and reverse bindings. Only after success may the
   receiver, six transit workers and sender extend that path to
   6,700,000 microseconds. Require completion of the refresh before
   the original grant and within 500 ms of its start. Refuse an
   altered or withdrawn return rule, a stale grant or a different
   session. No new registry checkpoint may be needed for recovery.
4. Require the actual sender to wait at least one or five seconds
   respectively and accept the replacement before two or seven
   seconds from the interrupted send, also before the active grant.
   Check five cumulative ACKs and the final digest. Expect 8,960
   or 2,560 repeated bytes, respectively, and no duplicate write.
   Expect 322 or 287 complete Ethernet crossings. The final case
   must require the renewed permission. A fixed elapsed test has a
   20-second local watchdog. Time limits never become permission.
5. Keep both captures and endpoint observations. Replay the BCP
   exchange from the declared fixture, regenerate the selected paths
   and link material, authenticate each delivered frame and verify
   clocks, receipts, comparison and file hashes. Preserve any failed
   attempt and record its cause before repeating. Exercise invalid
   inputs, changed source bytes, clock errors and denial of renewal
   separately. CI must replay the retained observations without
   repeating the timed experiment.

The frame traces cannot prove independent administration, actual
disconnection of a server, storage durability, or unobserved timing.
An internal test of three language implementations is not a third
party implementation. This series makes no change to the status of
NET-001-L or to the version of BCP.
