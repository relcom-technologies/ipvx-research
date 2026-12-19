# BOOTSTRAP-011 · Renewing permissions and recovering missing updates

**A relay can receive a new valid grant and still have to stop.** A later
signed withdrawal can already be waiting for its predecessors. During
12 recovery sequences all 144 fresh attempts made while a gap or proof
was outstanding stopped. When the relay had no notice at all, eight
attempts still passed on the old grant after withdrawal.

[Plan](plan.md) at `3dbb484f2606db4fc209c81e14b76e747979562b`.
[First run code](https://github.com/relcom-technologies/ipvx-research/tree/234423014fe07bd8a7e21e1409ee48443aff1d83/experiments/bootstrap-011)
at `234423014fe07bd8a7e21e1409ee48443aff1d83`. The [public inputs](evidence/) and
[replay](review.json) are at `23b8dc0f0991e839147485c7c2eca1c833f30a11`.
All times are simulated. No live registry or physical interface was used.

## State at one relay

Four disposable [witness workers](issuer11.py) in each of two deployments
bound themselves to a fixed test schedule and public device enrollment.
The [driver](run11.py) requested actual signatures in order, interleaved
with traffic. H1 has four signatures. Three sign each subsequent record,
rotating the absent slot. The signed times advance every three seconds.
The permission changes only once, at H6 (+15000 ms). One deployment
withdraws 1 to 2 and the other 2 to 1. Both exercise relay slots 3 and 4.

Each [path](path11.py) uses its own BCP sessions, replay counters, pending
queue and signed routes. At H2 the original H1 ticket became stale even
though the policy stayed the same. No retry recovered the ticket. All
subsequent probes are new DATA. Both endpoints deliberately retain H1
to test the relay against older peers. The underlying data links work
throughout. Only the delivery of registry updates to the relay varies.

The [reader](link11.py) retains three separate facts in one serialized
event loop. Only the first two survive reopening the checkpoint database.

1. The highest authenticated statement seen, even across a gap. Store
   its target before attempting contiguous installation. Retain the
   identity at each of the eight possible heights. A second verified
   identity at the same height closes the reader.
2. The latest contiguous signed head accepted by the existing Port. A
   valid statement can advance this head before its full support arrives.
3. The BCP actor's installed view. The actor can use it only if its
   height and identity match the target and the contiguous head and the
   local test clock still allows it.

This experiment assumes a trusted local SQLite file and a single writer.
A storage error stops this reader. Reopening preserves the last observed
millisecond. The BCP process, installed state and sessions stay alive.
Power loss, malicious storage rollback and a clock reset after reboot
remain outside this model.

## What happened on the twelve paths

Each row aggregates both directions of withdrawal and both relays.
Counts refer to fresh DATA. The twelve original held tickets are separate.

| Delivery of registry updates | Probes | Sent | Past deadline | Awaiting complete state | Policy denial |
| --- | ---: | ---: | ---: | ---: | ---: |
| Continuous | 176 | 136 | 8 | 0 | 32 |
| Missing H4 and H5 before withdrawal | 232 | 108 | 40 | 48 | 36 |
| Missing H3 and H4, later H6 and H7 | 304 | 116 | 72 | 96 | 20 |
| Total | 712 | 360 | 120 | 144 | 88 |

With continuous renewal, all four paths crossed the first deadline
without an outage. All four stopped new DATA in the withdrawn direction
at H6 while accepting the reverse direction. Both directions stopped at
+25500 ms because the test issued no H9. The 4500 ms test deadline comes
from [010](../bootstrap-010/README.md). It is independent of route liveness.

In the missing-H4/H5 case a verified H6 arrived at +15000 ms. At +15003
the relay had installed H5, a permission only 3003 ms old. Both directions
remained closed because H6 was already known. At +15004 a copy missing
the last proof byte advanced the stored head to H6. Reopening at +15005
still found H5 installed. At +15006 full support enabled only the opposite
direction. A subsequent H5 rollback failed. The [example trace](evidence/1-3-hidden.json)
contains the events and packets. The driver assigns those millisecond steps.
They do not measure recovery speed.

In the two-gap case the relay did not hear H6 at all. The original
direction still worked at +15000 and +16499 in each of four paths.
At +16500 H5 expired. The second recovery at H8 restored only the
permitted direction. The 1499 ms difference is one observed exposure
under this schedule. It does not bound time to learn a real withdrawal.

An [untrusted archive process](archive11.py) received a public prefix
addressed to the other relay and returned the last three updates in
the target envelope. It had no signing role. The recipient verified
all signatures, predecessor links, state commitments and name proofs.
Reopening is tested twice per repair, 24 times in total.

## A separate five-second clock check

A development check at 4310 ms and 9310 ms revealed a discrepancy at
exact equality. With ordinary binary floating point, `4.31 + 5` is
slightly smaller than `9.31`. The current BCP and Go comparisons allow
equality at the route deadline. This comparison checks that implementation
choice, without deciding a new standard rule.

The [procedure](clock-plan.md) was fixed at `23b8dc0f0991e839147485c7c2eca1c833f30a11`.
The [comparison](clock11.py) ran at `f896377e0b8b7ea616a9c79ce45c834ca59c4e0e`.
It rechecked a signed route in fresh endpoint contexts at each possible
millisecond offset from 4000 through 4999. The [Go test](../interop-001/goreceiver/renewal_clock_test.go)
used its native cache insertion and selection with existing session and
policy fixtures, without rechecking the Python test's signed bytes.

| Adapter | Route usable at age 4999 ms | 5000 ms | 5001 ms |
| --- | ---: | ---: | ---: |
| Python division by 1000 | 1000 | 880 | 0 |
| Python binary grid | 1000 | 1000 | 0 |
| Go integer milliseconds | 1000 | 1000 | 0 |

All 120 original differences are retained in [clock.json](clock.json).
The [new local adapter](ticks11.py) rounds down to a grid with 20 binary
fractional bits per second. Within its declared range it preserves
millisecond order and whole-second shifts exactly. A sample changes
by less than one microsecond. The signed UTC and the 4500 ms permission
check still use the original integer times. No extra grace interval was
added. The change applies to this lab only. Earlier experiments and the
pinned BCP Core remain untouched.

At `3e7faa8fab87fd2efca1622596e679542c42789f` an [end-to-end test](test_edge11.py)
renewed at 4310 ms, delivered both ways at 9309 and 9310, rejected both
at 9311, and delivered again after refreshing at 9312. A [fresh run](repeat.json)
with new keys on the binary grid matched every path summary and all 712
scheduled decisions. Only the first run's complete public frames are
retained here. The repetition receipt binds its replay digest.

## Reproduce the results

Use Python 3.13 with [pinned packages](../../bcp/requirements.lock) and
Go 1.26. Run in this directory with a fresh output directory.

```sh
set -eu
out=$(mktemp -d)
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
python3 -B -m unittest discover -s . -v
python3 -I -B verify11.py "$PWD/evidence" > "$out/replay.json"
cmp review.json "$out/replay.json"
python3 -I -B clock11.py > "$out/clock.json"
cmp clock.json "$out/clock.json"
(cd ../interop-001/goreceiver && go test -count=1 -tags stacklab -run '^TestEthernetRouteRenewalMilliseconds$' .)
python3 -I -B repeat11.py "$out/new"
```

[Verification](verify11.py) reconstructs all sixteen signed heights,
the 24 distinct public keys, the per-relay envelopes, clock conditions,
update ordering and role-specific outcomes. The [packet audit](frames11.py)
replays all 128 route extensions, 712 fresh inputs, 360 DATA outputs
(368280 Ethernet octets) and the original held items. A separate public
receiver checks even those inputs stopped before admission. A public
audit reaches the point where a private decryption key is required.
Successful decryption, actual output suppression, process and store
events remain harness observations.

The test is bounded to eight heights, two registry policies, existing
permissions and locally supplied trust and time. It does not provide
independent control of signers, unscheduled changes, a live registry,
multi-operator devices, a failover measurement or a release decision.
