# BOOTSTRAP-012 · Renewals decided during operation

**A grant can recover before a route does.** In two of twelve local
trials, a relay had complete current authority but the sender still
lacked a route. Refreshing the expired route at installation restored
four permitted sends. Four other attempts now reached the relay and
were correctly refused. The change did not prevent the 18 sends made
while the withdrawal was still unknown.

This is a laboratory experiment. The clocks, update channels and policy
decisions are synthetic. One operator controlled all keys. No live
registry, physical link or external implementation was used.

## From a schedule to individual decisions

[Procedure](plan.md) at `9d360d1df9e1aba3f908d1b90fd3f9fde8e8d7ab`,
[first code](https://github.com/relcom-technologies/ipvx-research/tree/edb3bcc1eeed5d35dd6924f3bc9489ef496e11f0/experiments/bootstrap-012)
and [measurements](review.json) at `bd1c2161a2dec559a3662dc86874a1b56e1fbba3`.

In [011](../bootstrap-011/README.md) each worker knew its full schedule.
Here each [signing worker](issuer12.py) binds to public pins and device
enrollment. The local controller requests one statement at a time.
The worker reconstructs its body, checks every signed predecessor,
including the heights where it did not vote, and compares its own
decisions with its stored journal. It records the next decision before
signing. A retry of the same request is permitted. The worker keeps
its secret key locally. Four witnesses sign H1 and a rotating three
sign each later height. The controller does not hold a pooled key.

After the two fixed startup steps, the [driver](run12.py) draws the next
interval after handling the current traffic. At issue it decides whether
to withdraw one direction. The final choice must occur by H7. A new
pair of endpoints would not normally remain on the initial state. Here
both deliberately retain H1, so that their stale requests actually test
the relay. We kept the original 4500 ms laboratory deadline and the
separate five-second inclusive route lifetime.

| Selected direction | Signed offsets of H1 through H8 in seconds | First withdrawal | Previous expiry |
| --- | --- | --- | --- |
| 1 to 2 | 0, 3, 5, 9, 12, 13, 18, 20 | H6 at 13000 ms | 16500 ms |
| 2 to 1 | 0, 3, 6, 10, 12, 14, 19, 20 | H7 at 19000 ms | 18500 ms |

## Traffic observations

Each row aggregates both deployments and both relay slots. The twelve
old queued items were stale at H2 and are excluded. A missing route
produced no DATA. An expired permission and a known gap stopped an
actual input before BCP admission. A policy refusal occurred inside BCP.

| Update channel | Attempts | Delivered | Expired | Incomplete | Denied | No route | Delivered after unseen withdrawal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| At issue | 272 | 182 | 16 | 0 | 74 | 0 | 0 |
| Withdrawal 750 ms late | 272 | 182 | 24 | 0 | 66 | 0 | 4 |
| Withdrawal missing until the next record | 272 | 164 | 40 | 20 | 28 | 20 | 14 |
| Total | 816 | 528 | 80 | 20 | 168 | 20 | 18 |

The last column is a subset of delivered packets. In deployment 1
the last such send was 3499 ms after issue. On deployment 2 the grant
had already expired when the withdrawal was signed. These are sample
points under the listed choices. They give no real-time delivery bound.
Even the always-permitted reverse direction lost 60 of 408 opportunities
through expiry, missing support or an absent route.

The [chain verifier](chain12.py) derives times from the signed body and
withdrawals from the registry commitment. The [traffic verifier](verify12.py)
reconstructs the arrival schedule and checks 796 DATA inputs, 528 DATA
outputs and 140 signed route extensions through the public BCP replay
from 011. The [first run](evidence/) retains both addressed copies,
events, samples and frames. The [fresh-key repeat](repeat.json) compared
every observed decision and event with the retained run. The signed
records cannot prove when random choices were made. Clock reads, process
order, decryption, suppression of output and the absence of an authorized
route are observations of the harness.

## Restoring a usable route

The [follow-up procedure](restore-plan.md) was fixed at
`d00b5a55fb6f0deede85997921af3add5248014b`. The [variant](run12.py)
and [comparison](restore12.py) were run at
`edc21cc557d8cd64d7011c6b8ef72ce22f30ad6e`. Ordinary refresh stays
on the four-second minimum spacing with one-second polling. When a full
installation restores usable authority and the previous refresh is
strictly older than five seconds, the variant also renews immediately.

On deployment 2 the last route refresh was at 15000 ms. Compare
[before](evidence/2-3-gap.json) with [after](restored/2-3-gap.json).

| Model time | Registry at the relay | Periodic refresh | Also refresh on installation |
| --- | --- | --- | --- |
| 20000 | H8 known, H7 missing | Both inputs stopped | Both inputs stopped |
| 20001–20003 | Incomplete chain or support | No route | No route |
| 20004 and 20005 | H8 installed | No route | 1 to 2 delivered, 2 to 1 denied |
| 21000 | H8 installed | 1 to 2 delivered, 2 to 1 denied | Same |

Across all paths this changed eight decisions. Of the 20 source refusals,
12 remained. The [paired result](restore.json) retains the full review
of one variant run and a digest of a second. Only the [two changed paths
and their chain](restored/) retain full follow-up frames. Both runs
repeated the 12 original schedules with new keys.

A separate [timing model](matrix12.py) enumerated 360 distinct orders
of the six intervals, five withdrawal heights and three channels.
Of the [5400 combinations](matrix.json), 492 changed, all with missing
updates. It counted 984 additional permitted sends and 984 policy
refusals. The number of sends before notice stayed the same. This is a
calculation on the declared sample grid. It does not measure frequency
in a deployment or the time needed to exchange route advertisements.

## Exercise for an implementer

The [IXR2 manual](reader.md) defines a standalone offline reader using
only public pins, update bytes and observation times. On each query
it reports the highest authenticated height, installed height and the
two eligibility decisions. It cannot determine whether a route exists.
The developer ZIP contains no reference implementation or answer key.
Keep the reviewer ZIP separate until the first response has been recorded.

At `bd1c2161a2dec559a3662dc86874a1b56e1fbba3` the input ZIP had SHA-256
`2942e626c8b3b461a31ffe39dada44b4405ad8fff571a4ac93b2ccf5dc841147`.
The corresponding reviewer ZIP had SHA-256
`d44b96942a525269e67294e0015ab50f89fea98bc4b1970201c9d0496f2df202`.
Later exports include the current revision, changing the ZIP digest.
The original cases.json digest was
`5543ea5636d467db8827fff1a5f89309f1df0eec3fbf46d5efc70ec1879dbc2d`.

A separate internal agent received only the developer inputs as reference
material. Its [Node.js 22.20.0 reader](manual/reader12.mjs) returned
[these first answers](manual/first.json) before comparison. The
[review](manual/checked.json) matched all 164 transcripts, as did
the [Go reader](reader12.go). There were 12 path transcripts and 152
controls. Of the 38 accepted transcripts, eight had no queries.
126 were rejected. The 826 successful query replies included 408 on the
recorded paths. This tests readability within one project. It does not
establish independent authorship, operating authority or adoption.

## Reproduce

Use Python 3.13 with [the pinned packages](../../bcp/requirements.lock),
Go 1.26 and Node.js 22. Start in this directory at a committed revision.
Use only your own trusted executable with the collector. The reviewer
accepts a data file and never runs the submitter's program.

```sh
set -eu
out=$(mktemp -d)
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
go build -trimpath -o "$out/reader12" reader12.go
python3 -B -m unittest discover -s . -v
python3 -I -B verify12.py "$PWD/evidence" > "$out/review.json"
cmp review.json "$out/review.json"
python3 -I -B repeat12.py "$out/repeat" "$out/reader12"
python3 -I -B restore12.py --check
python3 -I -B restore12.py "$out/variant" "$out/reader12" > "$out/variant.json"
python3 -I -B matrix12.py > "$out/matrix.json"
cmp matrix.json "$out/matrix.json"
python3 -I -S -B export12.py "$out/kits"
for role in inputs review; do
  unzip -q "$out/kits/bootstrap-012-$role.zip" -d "$out/$role"
done
python3 -I -S -B "$out/inputs/collect12.py" "$out/reader12" "$out/go.json"
python3 -I -S -B "$out/inputs/collect12.py" "$PWD/manual/reader12.mjs" "$out/js.json"
cmp manual/first.json "$out/js.json"
cmp "$out/go.json" "$out/js.json"
python3 -I -S -B "$out/review/check12.py" "$out/js.json"
```

For a new draw use `python3 -I -B run12.py "$out/new"` followed by
`python3 -I -B verify12.py "$out/new"`. Expect different decisions.
A trusted source of clock bounds after reboot, sustained issuance,
multiple independent owners, physical delivery, complete separation
from IP and a live registry are still open.
