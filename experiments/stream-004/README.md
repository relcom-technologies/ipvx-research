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

## Wire contract for a separate implementation

Use the [STREAM-002 OPEN and bulk formats](../stream-002/README.md#opening-and-renewal)
and [STREAM-003 grant checks](../stream-003/README.md#worker-deadline-check-after-the-trials).
This experimental profile adds one signed record type. All integers on
the wire are unsigned big-endian. `H` means SHA-256, `||` concatenates
bytes, labels are ASCII and `NUL` is one zero octet. Hash fields
contain raw bytes. The issuer seed is public test material. Anyone
can generate these fixtures.

### State and issuance

Start with `nodes`, `edges` and `connections` from the
[ROUTE-003 fixture](../route-003/evidence/inputs.json). Ignore its
later changes. Sort nodes by numeric `nft` and each other table by
`rule`, all ascending. Convert each row to an array of values in the
following order.

| Table | Fields in order |
| --- | --- |
| nodes | nft, owner, epoch, signing_key, encryption_key, status, roles |
| edges | rule, source, destination, version, source_epoch, destination_epoch, cost, max_ciphertext, traffic_mask, status |
| connections | rule, source, destination, version, source_epoch, destination_epoch, traffic_mask, max_hops, max_ciphertext, status, allowed_edges |

Hash the ASCII JSON array `[nodes,edges,connections]` of these row
arrays with no whitespace or trailing newline. Encode integers as
decimal numbers, byte strings as lowercase hex strings without prefixes
and `allowed_edges` as a sorted ascending array of those strings.
Call this hash the state root.

Let `P = H("IPvX/ROUTE-003/profile")`. A checkpoint is
`number:u64 || block_hash:32 || root:32 || 2000000000:u64`, with byte
lengths for hashes. The packet checkpoint C stays at number 1 with
the initial root and block hash `H(P || C.root)`. Initially the latest
checkpoint L equals C. For revision 2, change only the connection
indicated below in the latest view. Recompute the root even for
`keep`. Set L to number 2 with block hash `H(C.block_hash || L.root)`.

For source s in {1, 2}, DATA runs from s to 3−s and ACK in reverse.
The rule ID from a to b is
`H("IPvX/ROUTE-003/connection/" || decimal(a) || "/" || decimal(b))`
with unpadded IDs. Each cell below gives both the version and the
status of the corresponding connection. Value 1 means active and
2 withdrawn.

| Revision | Mode | DATA | ACK |
| --- | --- | --- | --- |
| 1 | base | 1 | 1 |
| 2 | keep | 1 | 1 |
| 2 | data | 2 | 1 |
| 2 | ack | 1 | 2 |

At issuance and full replay, check the BCP state view and both paths
with the original rule version 1, seven hops, traffic classes 0 and
1 and ciphertext sizes 1308 and 60 for DATA and ACK respectively.
Require admission for each active direction and `POLICY_DENIED` for
each withdrawal. Workers trust the signed projection of those rules.
They receive no proof of inclusion in the state root.

### Signed record

Use exactly 415 bytes. Offsets start at the magic and include both ends.

| Bytes | Field |
| --- | --- |
| 0–3 | `IXR4` |
| 4–35 | P |
| 36–115 | C |
| 116 | Source s |
| 117–148 | Primary OPEN context |
| 149–180 | Alternate OPEN context |
| 181–188 | Revision, equal to L.number |
| 189–268 | L |
| 269–309 | DATA rule ID (32), version (8), status (1) |
| 310–350 | ACK rule ID (32), version (8), status (1) |
| 351–414 | Ed25519 signature |

Sign `"IPvX/STREAM-004/revision" || NUL || bytes[0..350]` using
Ed25519 with seed `H("IPvX/STREAM-004/issuer")`. Provision the public key
`843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e`,
C, source and ordered pair of distinct nonzero OPEN contexts locally.

Start closed at revision 0. Install revision 1 locally before any bulk
traffic. Accept only the next revision in the table after checking the
signature, pinned fields, rule IDs, version/status pairs and checkpoint
formats and hashes. Require nonzero roots, L identical to C at revision
1, and equal roots at revision 2 exactly for `keep`. Reject any invalid,
stale or conflicting record without changing state. Allow bulk traffic
only while both directions are active and the grant is live.

### Ethernet notice and ordering

The source installs revision 2 locally and sends the identical signed
bytes down lane 0 then lane 1 in the DATA direction. Each frame is
exactly 461 bytes without FCS. Use the [bulk Ethernet addresses and
directed link key](../stream-002/README.md#bulk-frame), EtherType
`0x88b6`, then the signed record and a 32-byte HMAC-SHA256 over bytes
0–428 of the frame. Check the ingress port, neighbour, grant, length,
magic and MAC before using the record. Each relay installs it once
and replaces only the Ethernet header and MAC, even after withdrawal.
The receiver authenticates the copy from lane 1 under its own ingress
key and requires a byte-identical signed record without reinstalling it.

A notice carries no sequence field. Count it once on each traversed
directed link, including in the link digest over successive
`length:u16 || frame` pairs. Each next `IXB2` sequence equals one plus
the number of prior bulk and notice frames in that direction. Recheck
permission when releasing queued traffic. If allowed, use the current
outgoing sequence. Otherwise discard the queue and refuse further DATA
and ACK on both lanes.

### Codec vectors

For source 1 substitute contexts `H(0x00)` and `H(0x01)`, each hashing
one octet. For the frame vector only, send the `ack` record from node 1
to node 3 with link key `0x83` repeated 32 times.

| Input | SHA-256 |
| --- | --- |
| 415-byte base | `1f55515a8db047086f1df198167c50a55aa7e52fb39d92f9fc3d177a50057cf9` |
| 415-byte keep | `b807526929aa1ccc47b21443f3eb9c5eebd368bef59705c1c7d75bf8c8f64295` |
| 415-byte data | `1983ebfb8965f3a97885f853460f1e9ef667b8e1d9870034f6db9573e3e71f5b` |
| 415-byte ack | `48973085f4380dc661635763a8b51b2e79980e3386c18d5c648df19fcb7cc8c3` |
| 461-byte frame | `168bd3fcb63de71b7af3e91369618762bd778d3bbe1c6d998712615dff5b9245` |

## Measurements on 19 December 2026

[Procedure](https://github.com/relcom-technologies/ipvx-research/tree/625e2f56c0b24967ad94503269f692b70bb44253/experiments/stream-004)
and [measurement code](https://github.com/relcom-technologies/ipvx-research/tree/0df11925380169b6a1bcc6439183b6ca6f394e04/experiments/stream-004)
preceded all 24 trials. The Linux ARM64 image ID was
`sha256:3f60d73a717ae9080c97c8c2232867d523ef1c48eee109831f17d5c76f4dd5e0`.
The worker built with Go 1.26.4 had SHA-256
`5a97df5ad21187652b8c25cf214f832674e5029d5f6cb86bdcf0af816796bef7`.
The matrix completed in order on the first attempt. Each supervisor
recorded between 6.121 and 7.640 seconds including setup and teardown.
Each case used 348 BCP control frames. Across all cases the workers
recorded 5,180 additional Ethernet frames, including 336 policy notices.
All link counts agreed, with zero reported drops and all carriers up.
The supervisor confirmed private link removal after each case.

| Decision at the barrier | Trials | Bytes on disk | Bytes confirmed | Result |
| --- | ---: | ---: | ---: | --- |
| Keep both rights | 8 | 40,961 | 40,961 | Final digest verified |
| Revoke either right with DATA queued | 8 | 20,480 | 20,480 | Eight queued chunks discarded |
| Revoke either right with ACK queued | 8 | 30,720 | 20,480 | One queued ACK discarded |

In all 16 withdrawals every worker rejected the old projection. The
holding relay refused release, the source refused both fresh attempts
and no further bulk frame crossed a link. The eight controls also
rejected the old projection and completed on the selected lane. The
earliest grant still had at least 4.320 seconds left after the last
worker command in every trial. The controls and withdrawals used the
same barrier and the same two-path notification order.

| Elapsed from start of local issuance, ms | 16 withdrawals | 8 controls |
| --- | ---: | ---: |
| Revision signed and checked | 1.267–4.740 | 1.331–3.388 |
| First worker installed the change | 1.348–5.141 | 1.413–3.761 |
| All 14 workers installed the change | 2.789–25.988 | 2.858–12.984 |
| First permission probe returned a refusal | 2.905–29.950 | — |
| Relay refused queued traffic | 3.552–41.363 | — |
| Controller received last challenge response | 3.663–42.699 | 3.644–18.168 |

These are minima and maxima. The last challenge is the source's
second refused send in a withdrawal or the relay's release in a
control. The [slowest refusal](evidence/a-1-data-ack/run.json) occurred
with DATA queued at node 27 and only ACK permission withdrawn. The
receiver's previously written bytes survive an ACK refusal. Applications
need a rule for such unconfirmed data before resuming on a new connection.

The scheduler let the signed change reach everyone before requesting
release. This verifies checks on queued traffic under that ordering.
It establishes no bound on exposure while a notice is in flight or
missing. One operator supplied the issuer, keys, link grants and host
clock. Separate implementations by outside teams, independent registry
verification, overlapping traffic and live finality remain open.

## Offline reproduction

Use Python 3.13, the [Python dependencies](../../bcp/requirements.lock)
and Go as in [STREAM-002](../stream-002/README.md). From the repository
root, run the following without opening network interfaces.

```sh
python3 -B -m unittest discover -s experiments/stream-004 -v
(cd experiments/stream-002 && GOPROXY=off go test -count=1 .)
python3 -I -B experiments/stream-004/audit.py experiments/stream-004/evidence/a-0-ack-data 1 0 ack data
```

[Audit](audit.py) replays the BCP sessions, both OPENs, 28 renewal frames
and both policy generations. It reconstructs the scheduled commands,
worker replies and byte positions. [Wire verification](check_wire.py)
consumes every ingress frame, authenticates the link and sealed payload,
checks immutable bytes across hops, reconstructs the received file and
reconciles all worker ports and all 104 Linux interface counters. Tests
also change clocks, decisions, frames, file and link reports and recompute
the enclosing hashes before checking for rejection. The recorded clocks
and host counters are observations of the experimenter.

The [input exporter](../interop-001/export_inputs.py) includes the
[forward](evidence/inputs-a.json) and [reverse](evidence/inputs-b.json)
schedules generated by [portable.py](portable.py), plus 24 control captures.
The [Go test](../stream-002/notice_replay_test.go) checks the policy
signatures directly from these schedules. To use the exported inputs,
set `IPVX_INPUTS` to the absolute path of the unpacked kit and run the
Go test again. The kit supplies no worker replies. Trial names expose
the intended scenario. These are replay exercises with known conditions.

In each schedule, resolve `fixture` from the kit root and each
`capture` relative to the schedule. Verify both SHA-256 values.
Use [STREAM-002](../stream-002/README.md) to interpret the control
capture and derive the OPEN contexts. Check the initial projection
against those contexts, the fixture checkpoint and the pinned key.
Each `calls` row contains the node ID, operation, controller start,
worker response time and controller finish. Each `samples` row is
an ingress time and a base64 Ethernet frame. All times use microseconds
from a common monotonic clock per case. Check the arrival of each revision
against `installed_us`, including the second authenticated copy at the
receiver, which preserves the first installation time. Use the full
[records](evidence) to compare decisions and claimed refusals.

## Repeating the lab

Prepare the isolated Linux ARM64 image, local image ID `IMAGE` and
cross-built worker in a new private directory `out` as described in
[STREAM-002](../stream-002/README.md). Run from the repository root
with Bash. Stop at the first discrepancy and retain the output.

```bash
set -euo pipefail
lab=experiments/stream-004
for src in 1 2; do
  who=a
  if test "$src" = 2; then who=b; fi
  for lane in 0 1; do
    for hold in data ack; do
      for mode in keep data ack; do
        case_dir="$out/$who-$lane-$hold-$mode"
        bash "$lab/capture.sh" "$IMAGE" "$out" "$src" "$lane" "$hold" "$mode"
        python3 -I -S -B experiments/stream-002/unpack.py "$case_dir.tar" "$case_dir"
        python3 -I -B "$lab/audit.py" "$case_dir" "$src" "$lane" "$hold" "$mode"
      done
    done
  done
done
```
