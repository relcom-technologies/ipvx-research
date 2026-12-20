# BOOTSTRAP-006 · Recover an unacknowledged port decision

## Question

[BOOTSTRAP-005](../bootstrap-005/README.md) left an earlier identity
available after a process died before recording a conflict. Can a
separate durable source prevent use of that identity until a replacement
process has actually handled the missing input?

This proposal defines a local experiment for device authors. It keeps
the [INTEROP-004](../interop-004/README.md) signature checks and time
limits. It changes when an application can read the result. It gives
no packet permission, public EtherType, consensus rule or new BCP version.

## Trust boundary

A device owner commissions one trusted local sequencer per port and
protects the private request and reply channels. It is the only way for
the application to query the port. It can run with all external services
offline. The sequencer durably orders observations before delivery and
uses its own authoritative clock. The port verifies the original signed
evidence. The sequencer must never manufacture missing witness votes.
A checksum can detect accidental changes. It cannot authenticate either
end of an untrusted link.

This is a fixed 32-entry journal for one handover with no truncation
or wrap. No remote write access or secret material is needed. A source
that never received an observation, a dishonest sequencer and loss before
the source's own commit remain outside scope. The source must also resist
rollback on its own. Restoring just its old snapshot can erase an unsent
conflict, even when the receiver and clock never roll back. The two
local files provide no independent way to detect this loss.

## Local contract

UTF-8 JSON without a byte order mark, one object per LF-terminated
line, at most 8,192 bytes. Write zero as 0. Reject signed numbers.
No extra fields or duplicate keys. Binary fields are lowercase hex
without a prefix. All integers use exact unsigned values. In the hash
inputs use raw bytes and unsigned big-endian integers. Use SHA-256 for
H. The two literal UTF-8 prefixes use the Latin letters in IPvX, end
in one zero byte and include no line ending.

* Provision the same `slot`, `local`, `policy`, `old` and `commissioned`
  as INTEROP-004. Initialize sequence zero with
  `B = H("IPvX/BOOTSTRAP-006/start" || 0x00 || u8(slot) || H(local) || H(policy) || H(old) || u64(commissioned))`.
* For entry n, use
  `D[n] = H("IPvX/BOOTSTRAP-006/step" || 0x00 || D[n-1] || u64(n) || u64(now) || u16(len(proof)) || proof || u16(len(successor)) || successor)`
  with `D[0] = B`. Lengths count bytes. Time is the original trusted
  observation time in seconds. A retry preserves those bytes.
* Every request includes `op`, `seq`, `tail`, `now`, `checked`, `trusted`, `proof`,
  `successor`, `stop`. The time and sequence are integers, trusted is
  boolean and the other fields are strings. An unused binary field is
  the empty string. `stop` is empty during normal operation.
  At commissioning and on a probe set `checked` equal to `now`. For
  apply, `now` is the original source time and `checked` is the current
  trusted delivery time, both unsigned 64-bit seconds. Require
  commissioned ≤ now ≤ checked. Bind only the original time in D[n].
* Each reply includes exactly `code`, `head`, `seq`, `tail`, `decision`.
  Only an ACK carries a sequence, 32-byte tail and saved decision. Use
  zero and two empty strings for these fields elsewhere. Only a
  successful probe may expose an identity, as 32 bytes in `head`.
  The other replies always have an empty head.

| Operation | Input | Effect |
|---|---|---|
| commission | Sequence zero, empty tail, proof and successor, trusted commissioning time | Verify the seed and create the initial state once. ACK with 0, B and INITIAL. |
| apply | Sequence 1–32, prior digest, trusted time, IXR4 proof up to 830 bytes and/or IXU2 successor up to 1,003 bytes | Verify and commit one step, then ACK with n, D[n] and the resulting code. |
| probe | Current source sequence 0–32 and digest, time and trust flag, no evidence | Require the same durable sequence and digest. Revalidate at query time and return only the current decision. |

For a structurally valid apply, first recognize an exact repeat of the
last accepted sequence and digest. Return its saved ACK even if a later
probe advanced the clock. Never reapply it. Otherwise require exactly
the next sequence, the recorded predecessor and a delivery time at least as
recent as the clock floor. Return NACK on an envelope violation, gap,
substitution or rollback with no state change. A well-framed invalid
signature consumes its sequence and advances trusted time with decision
REJECT. The source enforces monotone issuance. Check the installation
window, signed validity and port clock floor using the actual delivery
time. Unprocessed entries can wait together in a queue. Retrying one
cannot backdate an installation. ACK records durable processing, including refusals. It does
not attest to successful authorization. Save the original decision,
new digest, sequence, clock floor and any changed evidence in one commit.
A signed conflict remains terminal even after an ACK was lost.

On probe, a mismatched pair gives WAIT_SYNC. A matching pair with an
untrusted clock or rollback gives REJECT. Use an empty INTEROP-004
observation for a matching pair with a trusted clock. Never let a probe
overwrite the last receipt. Missing, damaged or wrongly bound local
storage gives STORAGE with no head. A fresh process must open existing
evidence. Never initialize on a read error.

## Source and application rules

Serialize append, delivery and application queries per port. Commit each
entry at the source before forwarding it. Retain the oldest outstanding
entry until the ACK names its exact sequence and digest. After a lost
reply or restart, read the queue from disk and retry that entry. A
missing, malformed or mismatched ACK cannot retire it. The source must
not present any head while unreachable, damaged, busy or awaiting an ACK.
When caught up, pass its actual latest pair and a trusted current time
to the port under the same exclusion. Only INITIAL and ACTIVE with the
matching identity may disclose a head. The returned identity is valid
only for the checked observation. Avoid caching it across transitions.
Persist the trusted clock floor on a blocked read too. Refuse an older
delivery time even if the source has since restarted. Use one request
at a time on the local pipe. Discard the channel and replace the worker
after a timeout, truncated reply or framing failure. A reused pipe
could attribute a delayed reply to the wrong observation.

## Procedure recorded before measurement

Use temporary private directories and anonymous local pipes on one
POSIX host. Use Python 3.13 and the local Go toolchain with the same
synthetic inputs as INTEROP-004. Run Python then Go, each on slots
1 through 4. For each slot interrupt each of four deliveries twice,
in the order below. Use a fresh installation per trial. Terminate the
worker before commit (exit 73) or after commit but before returning
its ACK (exit 74). Require no reply. Reopen both journals and require
the application to see WAIT_SYNC before redelivery. A receiver one
entry behind must itself give WAIT_SYNC when shown the source tail.
Replay the outstanding input twice, discarding the first ACK. Require
identical receipts, commit the second at the source and verify the
fresh probe. Check a further process replacement after reconciliation.

| Delivery | Required durable decision | Allowed probe after replay |
|---|---|---|
| First certificate at T | WAIT_STATE | WAIT_STATE |
| Matching state at T + 1 | ACTIVE | ACTIVE with D2 |
| Other authenticated target at T + 2 | CONFLICT | REJECT |
| Invalid signature at T + 5 | REJECT | REJECT at T + 4, WAIT_STATE at T + 5 |

Use the second INTEROP-004 history in each slot's block of ten as the
seed. Take the proof from event 2 and state from event 1 of that history.
Use the sixth history's second proof input for the other target and
the fourth history's second event for the invalid signature. Use one-based
indices throughout. The first delivery needs no prior entries. For the
state and invalid signature, first process the certificate at T. For a
conflict, also install the matching state at T + 1. Replay trials use
the original observation time as delivery time.

## Additional controls specified before measurement

On slot 1 for both readers interrupt the source after saving a conflict
before delivery (exit 75), and separately after receiving the conflict
ACK but before recording it (exit 76). Require WAIT_SYNC before recovery
and REJECT after replay. Test an installation queued at T + 120 with
an interruption before or after receiver commit. On retry at T + 121
the uncommitted installation must give EXPIRED. The committed installation
must repeat the ACTIVE receipt. Probe both at T + 121 and the installed
one again at T + 1801, when its signed state must be rejected.

Also check a queue with more than one outstanding entry including a
conflict, incorrect receipts, a sequence gap, a replaced message,
untrusted time, absence of the source and expiry while waiting for
recovery. Compare the public traces from both implementations. Stop
at the first unexpected outcome, keep the progress log and record any
revised hypothesis before a repeat. These are local process failures.
Actual power loss, live forwarding and independently administered
operators require separate evidence.

## Measurements on 2026-12-19 UTC

The [procedure](https://github.com/relcom-technologies/ipvx-research/tree/43771b8d883b0c9a5afa5c3f7b8e0494fdad42f5/experiments/bootstrap-006)
was fixed before running the [implementation](https://github.com/relcom-technologies/ipvx-research/tree/5372aa2469a901a0754fec3300147ba660e547b4/experiments/bootstrap-006).
Python 3.13.1 and Go 1.26.4 ran on the same macOS ARM64 host.
The Python source used a separate SQLite database and an exclusive
directory lock across each operation. The receivers used SQLite or
atomic file replacement. No data interface or production service was
involved.

| Observation | Python | Go |
|---|---:|---:|
| Interrupted receiver trials on four slots | 32 | 32 |
| Application blocked pending reconciliation | 32 | 32 |
| Identical receipts after the extra lost reply | 32 | 32 |
| Conflicts still refused after a further restart | 8 | 8 |
| Separate source exit trials recovered and refused | 2 | 2 |

The result files were identical. [One copy](evidence/results.json)
is kept, SHA-256 `be892a64765e22b2260a6e6b2862f1c31c3f19447849ba580646f1a84369af94`.
The [log](evidence/run.log) records the trial order. Slot 1 starts at
`9d1e4be660c3d2427f2a06e1368cf1c6dad2eb2bd4cdf2c472637c49e0c170d1`.
The third entry in its conflict trial ends at
`2f80d9e4ff9b7ff62465b5ec5d3e24a9448bbdd6cb53939748b9c2cb2c9fd015`.

The same slot 1 state delivery at the installation deadline produced
two different outcomes at T + 121. Before-commit interruption led to
EXPIRED. After-commit interruption returned the saved ACTIVE receipt.
The port still rejected the expired head at T + 1801. A receipt must
never substitute for a fresh observation.

With three queued inputs the middle state became active internally.
The application remained blocked until the last conflict was committed
and acknowledged. A direct diagnostic query with an obsolete pair
could still read an old head from a receiver that had never seen the
queue. Deployments would have to enforce exclusive access through the
source. A remote party must not be allowed to choose the probe pair.

Both runs used the same local source implementation and one operator.
The lab has no independent external time, protection against full
rollback, queue rollover, production transport, or real power cutoff.
It cannot measure Ethernet withdrawal latency.

## Follow-up controls

The [source and channel tests](test_channel.py) extend the original
procedure. They use a disposable Python worker. At the measured revision
withholding one readiness notification at T + 2 let a later T + 1801
probe consume the earlier ACTIVE response. A blocked query at T + 121
also allowed redelivery at T + 120. The revised channel discards the
ambiguous exchange and its worker. The revised source commits trusted
query time before checking the backlog. The expected results are
WAIT_SYNC on the discarded pipe, REJECT on a fresh one at T + 1801,
and refusal of backdated delivery followed by EXPIRED at T + 121.

A separate negative control deliberately restores the source alone
between enqueue and delivery of a conflict. The previous head remains
readable. This demonstrates the storage assumption above. The original
measurements and their hashes remain attributed to the original revision.

The [framing checks](test_framing.py) also cover cases outside the
canonical INTEROP-005 inputs. Earlier Python parsing accepted additional
text encodings and negative zero. Go could provision uppercase hex
in the seed. Both readers must refuse these before commissioning.

On 2026-12-19 UTC the [corrected workers and source](https://github.com/relcom-technologies/ipvx-research/tree/a07f135ea5b46200407c53de068b175835ba0f1f/experiments/bootstrap-006)
passed the additional controls, including reproduction of the single
source rollback limitation. Replaying the original BOOTSTRAP-006 runs
and [INTEROP-005](../interop-005/README.md) with that revision reproduced
both result digests byte for byte.

## Reproduction

Use a private working directory on macOS or Linux with the same
dependencies as [BOOTSTRAP-005](../bootstrap-005/README.md#reproduction).
The command creates disposable local child processes and deliberately
stops them at the recorded boundaries. The persistent output contains
only test results. The recovery command tests both readers and refuses
a pre-existing output directory.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/bootstrap-006
python3 -B -m unittest discover -s "$lab" -v
python3 -I -B "$lab/recover.py" "$out/results" > "$out/run.log"
cmp "$out/run.log" "$lab/evidence/run.log"
for worker in python go; do
  cmp "$out/results/$worker.json" "$lab/evidence/results.json"
done
```
