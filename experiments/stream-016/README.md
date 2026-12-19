# STREAM-016 · Can an update stop a pending transmission?

One relay stopped the pending output in **all 16** trials where it
learned of a withdrawal before releasing that output. When nobody
learned of a withdrawal, both senders received confirmation anyway.
A local check cannot enforce an update that never arrives.

The [plan](plan.md) and [profile](profile.md) were fixed at
`2b220a1c22383b0ef7767cc3fd2522b2e6994ce5`. The first series ran on
2026-12-19 with [runner](run16.py), [participant](node16.py),
[local state](local16.py) and workers at
`606aa59aa5a9731228c13d974ce463e59e4a0aa2`. It completed in the planned
order. See [tool fingerprints](build.json), [captures and logs](evidence/)
and [derived observations](observed.json).

## What the two file workers saw

The 42-node fixture loses a transit site on submission of the
primary digest acknowledgement. At that point the receiver has
already saved 43,520 bytes. The workers exchange roles after 15
trials. Python sends first and Go second. Every row below includes
both directions with fresh openings. All thirty pairs of files were
reopened and compared at runtime.

| Observation at the fourth ingress | Trials | ROUTE submissions per trial | Extensions made | Bulk crossings | Sender |
| --- | ---: | ---: | ---: | ---: | --- |
| Same snapshot, any hold | 8 | 14 | 8 | 287 | Confirmed |
| DATA withdrawal issued, unseen by all | 2 | 14 | 8 | 287 | Confirmed |
| Request refused | 4 | 4 | 0 | 266 | Expired |
| Answer refused | 6 | 11 | 4 | 266 | Expired |
| Repeated DATA refused | 6 | 14 | 8 | 274 | Unconfirmed |
| Final ACK refused | 4 | 14 | 8 | 284 | Unconfirmed |

The request or answer could stop after authenticated admission but
before the next export or local grant. Once the renewal completed,
a relay could still withhold a frame produced by C. For DATA, the
two 1,280-byte blocks were already in the batch. Both reached the
fourth relay. It stopped the second at its input check. For ACK,
both blocks had reached the receiver and matched the saved bytes.
Neither refusal let the sender claim success.

A withdrawal in either direction yielded `POLICY_DENIED` in all 16
cases, including traffic travelling the other way. Four additional
trials advanced the synthetic checkpoint with both permissions intact.
The queued item belonged to the old opening and yielded `STALE_SCOPE`.
The remaining ten decisions were `RELEASE`, including the two
deliberately missed withdrawals. These counts describe the selected
matrix. They do not estimate a probability of loss.

## Timing and replay

From the start of the local read or issuance to the observer's receipt
of the decision took 1,524–5,039 µs. The relay's own observation to
decision interval was 395–2,109 µs. Each renewal or refusal finished
within 46,657 µs of the request observation. Workers reported initial
expiry 290–9,195 µs after 4 s or an unconfirmed retry 1,168–9,626 µs
after 6.7 s on the sender's clock. These local samples exclude any
real registry propagation or finality.

The [replay](verify16.py) checks 9,600 opening frames, 362 ROUTE
submissions, 8,310 bulk crossings (10,601,052 Ethernet bytes) and
240 signed participant exit reports. It reconstructs the
[registry projection](check_policy.py), the [pending egress](candidate.py)
and any [interrupted groups](partial.py). The missing primary ACKs
are logged separately. Offline verification checks bytes and
receipts. The temporary workers' directories no longer exist.

Before the run, tests caught truncation of oversized contexts,
a changed local view retaining the old root and a backwards local
clock. The workers also reject ACK credit at the exact cutoff. After
the run a review identified a missing order check between sender exit
and reading the receiver close in three refusal branches. The
[negative tests](test_evidence16.py) cover this, mixed trials, false
signed claims, timing, altered output and inconsistent exit reports.
The stronger replay reproduced the same observations from the
original captures.

## Reproduce

From this directory use Python 3.13 and the
[BCP dependencies](../../bcp/requirements.lock). CI runs the offline
checks. They do not launch a timed series.

```sh
set -eu
work=$(mktemp -d)
python3 -I -B verify16.py "$PWD/evidence" > "$work/observed.json"
cmp observed.json "$work/observed.json"
python3 -B -m unittest discover -s . -v
```

A fresh local run also requires Go, a C compiler and OpenSSL
development files. Use new paths. Allow about four minutes on a
quiet host. Session material and elapsed times vary. On macOS the
relay library embeds its build location. A second build in another
directory had the same disassembled instructions and a different
install name, UUID and signature. The recorded hashes identify the
binaries used for the retained series. The runner
stops on the first unexpected outcome and retains available evidence.

```sh
work=$(cd "$work" && pwd -P)
python3 -I -B build16.py "$work/tools"
python3 -I -B run16.py "$work/tools/peer" "$work/tools/relay.so" "$work/trials"
python3 -I -B verify16.py "$work/trials"
```

## Boundary

One host, one operator, a synthetic issuer, public fixture keys,
shared clock source, private pipes and a common supervisor. The
observer controls the delivery of the single projection and can
access both endpoint pipes. The event signatures bind the records
to the lab opening. They cannot establish an independent witness.
The test covers one renewal and one chosen observation. It provides
no bound on staleness across repeated renewals during a partition.
Physical interfaces, independent implementations, separate operators
and NET-001-L with a live registry remain open. No release decision
follows from this experiment.
