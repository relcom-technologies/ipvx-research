# STREAM-003 · Recovery across two endpoint implementations

## Question and scope

Can a Go endpoint and a separately written Python endpoint complete the
same stream after partial delivery, a lost intermediate acknowledgement,
or a lost acknowledgement of a verified file? The Python endpoint uses
the public [STREAM-002 wire contract](../stream-002/README.md) and a
local process interface, without reading the first endpoint's code.
Both programs are authored within one assistant team and share one
trusted control driver. This is a mixed-language measurement under one
operator. It cannot certify independent implementations.

## Procedure fixed before measurements

Use the STREAM-002 lab, synthetic checkpoint, 42 logical nodes, 52 veth
pairs, 52 BCP 0.2 sessions, twelve routes, two seven-hop openings, fresh
keys and renewed authorizations. Keep the 14 separate processes. Node 1
uses Go and node 2 uses Python. All bulk relays use Go. The endpoints
receive no failure flag, offset, process status or retry command. The
worker on node 7 is the only worker given the injection mode. Keep the
two original channel contexts. Every retry uses fresh encryption on the
other channel, with its own sequence numbers and keys. No chain writes.

Test 40,961 bytes first. In the following order test sources 1 then 2
for each row. Then test 1,000,000,000 bytes for source 1 with `prefix7`
and source 2 with `final`. Both large transfers must first pass the full
short matrix. Require the exact SHA-256 of bytes i modulo 251 after
synchronization and reopening, a final ACK containing that digest and
a separate hash of the reopened file after endpoint exit. Keep all
failures. Stop the series at the first discrepancy and record a revised
procedure before repeating a failed trial.

| Mode | Position | Relay action | Chunks compared without rewriting |
| --- | --- | --- | ---: |
| prefix1 | Middle batch | Forward one DATA, hold seven | 1 |
| prefix4 | Middle batch | Forward four DATA, hold four | 4 |
| prefix7 | Middle batch | Forward seven DATA, hold one | 7 |
| ack | Middle batch | Forward every DATA, hold its ACK | 8 |
| final | Last batch | Forward every DATA, hold the digest ACK | 1 short, 2 large |

The middle position is floor(total / 20480) × 10240. The final position
is floor((total − 1) / 10240) × 10240. Confirm SIGKILL of the relay while
the specified frames remain held. Leave all links up. Stop renewing
the primary after the kill. The sender waits one second from the first
attempt, or five seconds for a final ACK to allow full file verification.
Only after timeout send that entire batch again on the disjoint path,
once. Require an authenticated replacement ACK within two seconds of the
original attempt for an intermediate batch or seven seconds for a final
batch. Continue on the backup. Hold the receiver open for six seconds
after a primary final ACK to handle a lost reply. No further retry.

On the first backup DATA allow only a complete batch starting at the
beginning of an interrupted batch, the next boundary when no part has
arrived, or the start of the most recently completed batch if its ACK
was lost. Compare previously accepted bytes against the file at the
same positions. Reject any discrepancy, gap, older replay, invalid
sequence, mixed batch, return to the primary, expired permission or
invalid record. Never acknowledge a partial retry. Check these rules
locally as well as over actual private Ethernet.

Retain the complete control capture, every short bulk ingress and the
same boundary samples as STREAM-002 for the large files. Compare counts
and byte totals to Linux for every interface, require zero reported drops
and matching send and receive digests per directed link. Independently
check the received prefix, file frontier before the switch, duplicates,
ACK coverage, actual sender timestamps and the retry position. Publish
the sender times with the portable input schedule. A large recording
cannot establish every payload byte independently.

Use one fresh Linux ARM64 container per case, no external network, no
host mounts, no credentials, read-only root, at most four CPUs, 2560 MiB
memory, 192 tasks, 1400 MiB temporary filesystems and 220 seconds.
Retain the STREAM-002 namespace, privilege drop and cleanup requirements.
This experiment covers one failure with ordered per-link delivery and
one batch outstanding. It excludes general reordering, congestion,
malicious storage, untrusted key provisioning and crash recovery of the
endpoints themselves.

## Worker deadline check after the trials

The controller's signature checks and timestamps do not establish when
a worker processes a queued grant. For each lane keep its last exclusive
deadline D in monotonic microseconds, initially zero. At local processing
time T require 0 ≤ T < U ≤ 190000000 and U − T ≤ 4500000 for the supplied
deadline U. Require U > D. If D is nonzero also require T < D. On failure
stop processing the transfer. Never clear a deadline to accept a late
renewal. An expired context requires a new opening. Expiration of one
lane does not authorize or invalidate a separately granted lane.

The initial Go predicate accepted a delayed extension at or after D.
The Python endpoint already rejected it. To reproduce the difference,
read the `renewals` lists in the twelve portable schedules. Use
`start_us + 4500000` for U and first test processing at `end_us`.
For each extension independently substitute T = D − 1, D and D + 1
from the same prior state. Only the first substitution may succeed.
All 107 controller observations were timely. The 83 extensions give
249 synthetic boundary decisions. The original Go predicate accepted
166 late substitutions. The corrected predicate and Python reject all
166 and accept the 83 timely substitutions. A Linux ARM64 test also
invoked the worker's actual renewal handler with an expired primary and
a valid alternate. It rejected the late grant and preserved both deadlines.
Run `go test -count=1 -run TestLease -v .` inside `experiments/stream-002`
on Linux for the worker, limit and schedule tests. Other hosts run the
last two. Run `python3 -B -m unittest test_audit.Recovery.test_worker_grant_boundaries`
inside `experiments/stream-003` for the Python schedule. These are offline tests.
The Ethernet results below retain the original binary identity. They
do not measure queue delay at individual workers or exercise this fix.

## Sender deadline clarification

The earlier plans used the word “within”. For subsequent work use
the exclusive limits in the [sender contract](../interop-009/sender.md).
Measure from the original send, including time spent waiting for a
renewal or a retry. Require elapsed time below 1,000,000 µs for a
regular ACK or 5,000,000 µs for a final ACK. The corresponding bounds
for recovery are 2,000,000 and 7,000,000 µs. A switch may begin at
the initial deadline only with a live alternate grant.

The Go worker previously allowed equality at ACK acceptance. Both
offline readers also accepted equality in the recovery timestamp.
The Go and Python senders now check the deadline and grant together
before submitting DATA and again after checking the ACK contents.
The latter sample determines acceptance. These checks cover application
decisions. They cannot establish when a device physically transmits.

The stricter replay passed all four STREAM-002, twelve STREAM-003 and
twelve INTEROP-007 records from the original runs. The smallest margin
before the recovery deadline was 986,317 µs in the
[INTEROP-007 ACK case](../interop-007/evidence/b-40961-ack/node-2.json).
Earlier evidence lacks acceptance times for ordinary ACKs and exact
local grant installation times. The recorded binaries remain unchanged.

## Replay contract

Use the [portable schedules](evidence/inputs.json) and the associated
twelve control captures. Verify the digest of the initial ROUTE-003
fixture, then each PCAP digest. Start with a new registry view, clock
origin, port state and journals for every trial. Apply the [STREAM-002
opening, lease, framing and cryptographic rules](../stream-002/README.md).
The control ledger keeps the STREAM-002 schema. This experiment extends
the retry behavior. It makes no new wire-format assignment.

The input schedule keeps the meanings of `receiver`, `anchor_us`,
`observed_us`, `opens`, `renewals`, `samples` and `kill_confirmed_us`.
A schedule adds `mode` from the table above and three monotonic
`sender_us` observations. The first, `attempt`, is the start of the
batch later repeated, before sealing its first DATA. The second, `retry`,
is the timeout observed before resending. The third, `recovered`, follows
authentication of the replacement ACK. Compute the wait as retry minus
attempt and total recovery as recovered minus attempt. The clock values
come from lab observations. Establish causality independently against
per-hop receive times. They cannot establish a trusted external clock.

1. Process primary batches from byte zero. Let F be the position of the
   first unwritten byte. Let P be the next wire position. Initially
   both are zero. Within each lane require the exact link sequence as
   well as the expected STREAM-002 position and length. Every batch
   starts at a multiple of 10240 and uses the largest possible count
   through the end of the file, up to eight. Empty, incomplete and
   overlong records fail. A valid DATA at P = F advances both counters
   by the length actually written.
2. Allow a single transition from primary to alternate at the first
   DATA of a batch. For the new batch start B require B = F or, when
   F > 0, B = floor((F − 1) / 10240) × 10240. Reset only P to B.
   Each valid DATA at P < F must match the bytes already on file at P.
   Advance only P on a match. End the transfer on a mismatch. Require P
   never to exceed F. This rule allows a verified last batch to be read
   back even when F equals the total. Do not mix lanes within the retry.
3. Return a cumulative ACK only when P has reached the batch end. Never
   infer batch completion from F alone. Require a verified file digest
   before issuing any ACK at end of file. A retry of that ACK requires a
   fresh full comparison of the last batch. The local sealed object
   remains private and unchanged. The receiver may reuse the verified
   digest. A missing reply on the alternate ends this experiment.
4. For each `prefixN` case, the first N primary DATA records at the
   middle position reach the receiver. The others stop on ingress at
   node 7. Expect no primary ACK for that batch. For `ack` and `final`
   all DATA records reach the receiver and the reverse ACK stops on
   ingress at node 7. In each case use the failed batch start as the
   sequence base for the alternate. Derive time bounds from the table
   and procedure, and recheck all active grants. Never rely on the
   state of the primary grant to authorize the alternate.
5. For large objects the saved batch starts are 0, 499988480, 499998720
   and 999997440. For a lost final ACK only the last batch is repeated.
   Verify each observed duplicate against its counterpart. Count
   overlapping destination ranges once. Report any gaps and distinguish
   the digest in the ACK from a digest computed over a complete capture.

## Offline verification

Use Python 3.13 with the repository's `bcp/requirements.lock` and
Go 1.26. The checks below use the repository root and no live interfaces.

```sh
python3 -B -m unittest discover -s experiments/stream-003 -v
(cd experiments/stream-002 && go test -count=1 . && go vet .)
python3 -I -B experiments/stream-003/portable.py | cmp - experiments/stream-003/evidence/inputs.json
python3 -I -B experiments/stream-003/audit.py experiments/stream-003/evidence/b-40961-final 2 40961 final
```

For a new local measurement follow the STREAM-002 isolation, image
preparation and build instructions. Use a fresh private directory
`out` containing the ARM64 worker and the immutable local image ID
`IMAGE`. Run the following in Bash from the repository root. Stop on
any failure and preserve the archive before changing the procedure.

```sh
set -eu
run_stream_case() {
  local source=$1 size=$2 mode=$3 label=a lab=experiments/stream-002
  if test "$source" = 2; then label=b; fi
  local trial="$out/$label-$size-$mode"
  bash "$lab/capture.sh" "$IMAGE" "$out" "$source" "$size" "$mode"
  python3 -I -S -B "$lab/unpack.py" "$trial.tar" "$trial"
  python3 -I -B experiments/stream-003/audit.py "$trial" "$source" "$size" "$mode"
}
for mode in prefix1 prefix4 prefix7 ack final; do
  for source in 1 2; do run_stream_case "$source" 40961 "$mode"; done
done
run_stream_case 1 1000000000 prefix7
run_stream_case 2 1000000000 final
```

## Measurements on 2026-12-19

Procedure revision `bedd8b9f3536a3a29724496da8eb55d7b473976e`.
The twelve runs used `8049e929ded2953f0750331ddc6ed4f6e3f25d31`.
The Go 1.26.4 Linux ARM64 worker had SHA-256
`a96786bc3e7c6e9ff643a711985e9edc002a5dc0e2388950b95ddb26e4df3dbe`
and the Python endpoint file had SHA-256
`b62b9a538c06c1ea6e960f926903511b159a262a2ff30a39bf04cfe01c1e6e5c`.
Each cell is one observation. Recovery includes the initial timeout
and verification of the replacement ACK. The receiver compared the
listed number of bytes at existing file positions on each retry.

| Mode, 40,961 bytes | Go → Python recovery (s) | Python → Go recovery (s) | Bytes compared per retry |
| --- | ---: | ---: | ---: |
| prefix1 | 1.007204 | 1.009086 | 1280 |
| prefix4 | 1.010718 | 1.008141 | 5120 |
| prefix7 | 1.006259 | 1.005496 | 8960 |
| ack | 1.005195 | 1.006652 | 10240 |
| final | 5.003096 | 5.007892 | 1 |

| Direction, 1 GB | Mode | Sender time (s) | Recovery (s) | After timeout (ms) | Prior frontier (bytes) | Bytes compared |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Go → Python | prefix7 | 34.096049 | 1.005482 | 3.235 | 500007680 | 8960 |
| Python → Go | final | 36.668072 | 5.004916 | 2.467 | 1000000000 | 2560 |

Sender time runs from initial grants at the sender to completion,
excluding opening and independent post-run verification. Both large
reopened files and their digest ACKs matched SHA-256
`92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e`.
The two large cases used different faults, so their times cannot isolate
a language effect. All three final-ACK retries started after the primary
grant expired. The alternate had continuous grant coverage.

All twelve cases completed on their first run. Across them the receivers
compared 51 duplicate chunks covering 62,722 bytes. The offline audit
replayed all 5,338 control frames and all 3,052 short bulk frames. The
large transfers account for 6,152,401 and 6,152,366 bulk frames over all
hops. Only 262 and 227 are retained, covering 33,280 distinct destination
bytes per large object. Link digests agreed at both ends, interface
counts matched and the kernel reported no drops. These are measurements
from one private Linux host. The BCP control plane and the bulk relays
remained common. There was no live change of rights, independent operator
or commercial equipment in these trials.
