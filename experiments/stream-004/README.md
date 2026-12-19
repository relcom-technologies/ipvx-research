# STREAM-004 · Withdrawing permission during an active transfer

## Procedure fixed before measurements

Test whether a signed change reaches every selected worker over the
native links and prevents a previously admitted DATA batch or ACK from
leaving a relay. Keep both paths up. Distinguish an explicit decision
from expiry, a failed link and a missing acknowledgement. Measure the
interval from the start of **local synthetic issuance** to first refusal.
There is no submission to a public chain or finality measurement.

Use the [STREAM-003](../stream-003/README.md) private Linux ARM64 lab.
Use 42 logical nodes, 52 veth pairs, the synthetic ROUTE-003 registry,
52 BCP 0.2 sessions, twelve alternatives, two seven-hop openings and
14 separate workers. Keep node 1 on Go, node 2 on Python and all relays
on Go. Use the same 40,961-byte object, AES-GCM records, per-link
authentication, grant bounds, unprivileged processing and full captures.
Keep the registry authority, test keys, trust provisioning and step
scheduler under one operator. Do not use any external network, real
credential or host mount. Use a disposable read-only container per trial,
at most 4 CPUs, 512 MiB memory, 192 tasks, 96 MiB of temporary filesystems
and 75 seconds. Remove the private interfaces after each case.

1. For sources 1 then 2, test active lanes 0 then 1. On each lane hold
   DATA then ACK. For each combination issue `keep`, `data`, then `ack`.
   These are 24 separate trials with fresh BCP openings and signatures.
   Keep the initial packet checkpoint fixed. Check both DATA and ACK
   rights on both routes before proceeding. Give all workers a signed
   initial projection of the two connection records. Refresh the two
   routes once and use the earlier of the two grant deadlines. Require
   all traffic and challenges to finish before that deadline.
2. Transfer the first 10,240 bytes on lane 0 and the next 10,240 bytes
   on the selected lane. Send a third batch on that lane. At its middle
   relay (7 or 27), authenticate and queue either all eight DATA frames
   before forwarding, or the reverse ACK after the receiver has written
   that batch. Use a deliberate scheduling barrier to make the pending
   work and ordering reproducible. No silent loss, timeout or link cut.
3. Start the issuance clock only after the hold. Produce a new synthetic
   latest checkpoint and signed revision. Keep both connections active
   or withdraw only the forward or only the reverse rule as specified.
   Check the new state with BCP admission and validate the projection
   before handing the signed bytes to the source. Send the revision over
   Ethernet from the source along lane 0 and then lane 1. Each worker
   authenticates its own first observation. Forward the notice as control
   traffic even when data permission has just ended. The receiver checks
   the second copy without applying a second transition.
4. Ask each participant to try the signed old revision again. Reject it
   without altering either the installed generation or decision. Record
   the first observation at every worker and each permission check. Then
   explicitly attempt to release the held batch or ACK. Under either
   withdrawal require refusal at the holding relay and fresh attempts at
   the sender to fail on **both** routes. Require observation by all
   14 participants and rejection of the held traffic and both attempts
   within **500 ms** of issuance. Do not count disabled traffic as proof
   without a recorded refusal. Check no further bulk frame was transmitted.
   Expect the sender to have confirmed 20,480 bytes. Reopen and verify
   exactly 20,480 bytes at the receiver for held DATA, 30,720 for held
   ACK. No valid completion or final digest ACK may be claimed.
5. Under `keep`, require the same distribution, old-revision rejection
   and access checks within 500 ms. Release the queue and finish all
   five batches on the same connection. Require the final ACK with
   matching digest, and a separate read of the entire file. In every
   case compare the observed bytes and phases to the signed rights and
   the per-hop captures, both endpoint logs, link digests, Linux counts
   and zero reported drops. Stop at the first discrepancy. Retain the
   failure and commit an amended procedure before retrying.

The barrier bounds and measurements apply to a scheduled transfer on
one host. They do not measure free-running packet races, simultaneous
flows, host clock skew, independent operators, a partitioned control
path or real registry latency.
