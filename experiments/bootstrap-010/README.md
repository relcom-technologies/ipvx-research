# BOOTSTRAP-010 · A relay that missed a withdrawal

**Eight first packets still arrived after a withdrawal had been signed.**
At +4499 ms the relay in those trials was still using the earlier permission.
With the same signed timestamp and an experimental 4500 ms limit, all eight
attempts at or beyond the boundary stopped. This is a tradeoff. An otherwise
healthy path also closes if no new state is available by the deadline.

[Plan](plan.md) at `3b46520197f9dbbb4ea4bf243958f6318edd905f`.
[Measured code](https://github.com/relcom-technologies/ipvx-research/tree/ffa1c3df0768677223f75d435c68c4f1a0218e7f/experiments/bootstrap-010)
at `ffa1c3df0768677223f75d435c68c4f1a0218e7f`. The [public records](evidence/)
and [first replay](review.json) are at `b1abbbb0983bd07bd9f93cb296a133a0e81cd789`.

## What the relay knew

Two local deployments each had four witnesses. They approved an initial
checkpoint (H1) at synthetic offset zero. Each of twelve isolated paths
per deployment admitted its own first eight-byte DATA to a memory queue.
Only then did three witnesses approve H2, dated +4000 ms. One deployment
withdrew 1 to 2, the other 2 to 1. Both tested relays 3 and 4. **Only
registry delivery was interrupted.** Data links and the endpoint views
at H1 were kept available.

| Before release | Offset, ms | Held DATA | Trials | Bytes delivered per trial |
| --- | ---: | --- | ---: | ---: |
| H2 complete | 4499 | STALE | 4 | 0 |
| No notice | 4499 | SENT with receipt | 4 | 8 |
| H1 received again | 4499 | SENT with receipt | 4 | 8 |
| H1 received again | 4500 | EXPIRED | 4 | 0 |
| No notice | 4501 | EXPIRED | 4 | 0 |
| H2 missing last proof byte | 4499 | UNAVAILABLE | 4 | 0 |

All 24 DATA and session checks were still current before the release
decision. The [guard](fresh10.py) uses a relay's verified head, installed
view, monotonic ticks and a trusted UTC origin. Its local interval ends
4500 ms after the **signed** time, regardless of when a copy arrives.
It rejects backward ticks and inconsistent clock pairs. If H2 passed
signature validation but its proof was incomplete, a second SQLite
handle found H2 while the installed view was still H1. The [relay](path10.py)
could use neither state to release the held packet. All 16 refusals
left the queue empty. The successful cases show a remaining exposure of
499 simulated ms after H2 in this schedule. They give no real-time bound
for a partition, ledger finality or propagation.

## Repair without another signature

The [driver](run10.py) discarded the witness directories after issuance.
For each connected relay, a [cache process](cache10.py) stored two public
frames and exited. A new process checked the frames again under locally
supplied pins and prepared H2 for the other relay. Only the envelope
address changed. This models copying a signed statement over local pipes,
without trusting the copy holder or inventing a new on-wire sender.
Four restored frames served the 24 isolated trials at +4750 ms.

In all 24 trials H2 installed, a later H1 failed with `rollback`, the old
ticket was absent and a fresh packet in the withdrawn direction failed
with `POLICY_DENIED`. The opposite direction delivered a fresh datagram.
Receiving H2 could not retract bytes already delivered. A process restart
here concerns the public copy holder. No relay went through a power loss.

[Public replay](verify10.py) rebuilds the two registries through the
earlier readers, checks the exact update schedules, replays a fresh port
per path, verifies [packet signatures and policy](audit10.py) and checks
24 distinct queues. The PCAPs retain three paired votes at each height.
The separate four first votes reconstruct the H1 actually used in every
relay. The observed outputs contain 40 frames, comprising eight first
packets, their eight receipts and 24 reverse datagrams. Decryption, actual
delivery, process order, missing sends and clock samples are harness
observations. Public bytes alone cannot prove them.

## Portable exercise for implementers

The [comparison plan](reader-plan.md) and [reader contract](reader.md) were
fixed with the trial records. The additional exercise asks what to do if
the local clock supplies a **range** of possible UTC times. For example,
H1 still allows [4450, 4499] ms and stops for [4450, 4500] ms. A complete
H2 cannot be used while the earliest possible time precedes +4000 ms.
A real device would need a defensible source for those bounds. The four
output octets describe a decision and grant no authority.

An internal agent received only the contract and the earlier
[assembly definitions](../bootstrap-009/assembly.md) as protocol inputs
for its [Go reader](reader10.go). The [Python reader](reader10.py)
uses existing project libraries. The [first comparison](comparison.json)
at code revision `933866ba099ecdf15341d01a2462aa1db58e5423` matched all
[176 expected answers](expected.json) in each language. Of 80 well-formed
histories, 12 permitted release, 34 invalidated the held binding, 24 had
expired and 10 had unavailable state. Both readers refused the remaining
96 inputs. These selected cases do not estimate network outcome frequencies.

The [corpus](cases10.py) includes the 24 release schedules and 16 distinct
post-repair histories. The other histories exercise both time boundaries,
roles, distinct signing subsets and malformed records. A separate disposable
[fixture generator](fixture10.py) produced [two conflicting successors](conflict.bin).
Each passed alone. Both orders and partial variants were refused together.
No actual witness from the measured series signed a conflicting statement.
The portable test is stricter about malformed input than the live event loop.
It permits only the explicitly specified one-byte omission as partial support.

## Reproduce offline

Use Python 3.13 with [pinned packages](../../bcp/requirements.lock) and
Go 1.26. The original host used Python 3.13.1, cryptography 50.0.2 and
Go 1.26.4 on macOS arm64. Run from this directory.

```sh
set -eu
out=$(mktemp -d)
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
(cd ../bootstrap-007 && go build -trimpath -o "$out/founding" .)
(cd ../name-001 && go build -trimpath -o "$out/legacy" ./cmd/provision)
python3 -B -m unittest discover -s . -v
python3 -I -B verify10.py "$out/founding" "$out/legacy" "$PWD/evidence" > "$out/replay.json"
cmp review.json "$out/replay.json"
go vet reader10.go
go build -trimpath -o "$out/reader" reader10.go
python3 -I -B compare10.py "$out/reader" > "$out/comparison.json"
cmp comparison.json "$out/comparison.json"
```

For a fresh experiment use `python3 -I -B run10.py "$out/founding" "$out/new"`.
Pass that new directory to verify10.py. The devices and witnesses will
have different keys, so compare outcomes instead of raw file digests.

To generate two distributions from a committed checkout, run
`python3 -I -S -B export10.py "$out/kits"`. Check each SHA256SUMS.txt.
Give only bootstrap-010-inputs.zip to the implementer. Keep
bootstrap-010-review.zip separate until the first response has been
recorded. The reviewer accepts JSON only. At revision
`5302cd201a688529e1fcbd3341ab2023a15be512` the SHA-256 digests were

| Archive | SHA-256 |
| --- | --- |
| Developer | `9615f995b3e1d5978a5b527071ed6044d0f3206b9ecaaa6472344be129a6080d` |
| Reviewer | `172a0f4bbde49d5c2c7b8c9f7d473c3e9951a91043ce6d13ac94e8f3a9095104` |

The revision file changes the archives at later commits. The case digest
stays fixed. This is one team's experiment with a two-height synthetic
registry, no live IP or DNS dependency, no physical links and no independent
operators. Sustained renewal without a policy change, recovery across
several missed heights, clock trust after reboot and external reproduction
remain open. The 4500 ms limit has no effect on BCP 0.2 or NET-001-L.
