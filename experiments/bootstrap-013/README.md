# BOOTSTRAP-013 · Reacquiring time after process loss

A fresh signed time interval can close a path when suppliers have heard
about a withdrawal. The same check can still admit packets if **all**
suppliers and the relay agree on an older, unexpired grant. A reboot
alone does not settle that question.

| Local comparison | Paths | Worker stops | DATA probes | Delivered both directions combined | Sent in withdrawn direction from H5 onwards |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Restart and missing records](review.json) | 4 | 12 | 264 | 96 | 0 of 76 |
| [Timing of the first notice](delay-review.json) | 8 | 8 | 192 | 104 | 16 of 64 |

These are separate experiments. Both use local memory links, synthetic
times and disposable keys under one operator. Counts exclude the initial
queued packet on each path. The path verifies plaintext at the receiver
during collection. Public replay checks wire evidence without private
keys. No physical restart, independent clock service or live registry
was involved.

## Where the decision lives

The test keeps the BCP endpoints on H1. The relay has its own verified
registry and the packet actors keep their existing sessions and clocks.
A second process owns a [SQLite ledger](ledger13.py). It saves signed
registry frames, the highest seen height even across gaps, the contiguous
installed head, the greatest accepted time attestation and a lower time
bound. It verifies retained frames again on opening. It assumes durable
storage with no rollback, a single writer and trusted local provisioning.

On a forced stop the [driver](run13.py) waits for its own child to die
before opening the same ledger in a fresh process. Model elapsed time
starts at zero again. No previous time estimate or open request survives.
Four [local suppliers](timesource13.py) hold distinct clock keys, separate
from the registry voters. The driver provides their observations. The
[worker](worker13.py) estimates time using a fresh nonce and three or
four signed replies under the [IXT3 rules](reader.md). One incorrect
interval is allowed under those rules. Every supplied checkpoint must
agree. Even unanimous clock signatures cannot install a registry entry.

Before each use, require the installed head, highest signed registry
height and attested head to agree. Check the identity against the
packet actor's active head, then apply the ordinary BCP checks. Recheck
on transmission. The full time interval must fit inside the grant,
including its start and excluding its end. These parameters are test
inputs. The experiment makes no change to the live freshness rule.

## Restart series

[Plan](plan.md) at `75ab20e1e375630607cba5cbbd02cbbcfd9200af`,
[steps](steps13.py) and collection code at `0a9e12020ee42258dd02fbebcccaba419a8e3c8e`,
[public records](evidence/) at `c26348eab4386f5da79d0858e15b04f94ae41414`.
The fixture uses the [012 issuer](../bootstrap-012/issuer12.py) with
a fixed schedule. Registry witnesses produce the eight signed checkpoints
before path playback. Delivery to the relay follows the script. Neither
the eligibility worker nor its database receives future updates.

- Each path held H1 DATA until H2. Transmission returned `STALE` and
  a second attempt returned `NO_TICKET`. No candidate reached the sink.
- At 3500 ms the worker restarted closed. Old replies, two replies,
  disjoint times and a clock behind the saved floor failed. Three
  consistent reports and one outlier restored use. Later an excessive
  round trip and conflicting heads both closed the gate.
- H5 withdrew one direction at 9000 ms. Relay 3 installed it. Relay 4
  received its identity from the time suppliers while missing the update.
  After restart a fresh round naming H4 passed the stateless computation
  and failed the durable height check on both relays.
- Relay 4 learned H6 before H5. It stayed closed through worker loss,
  reattestation and installation of H5. Presenting H6 again restored
  the permitted direction. The two endpoints retained their initial view.
- At 17489 ms the clock interval ended at 17499. One millisecond later
  the upper end reached 17500 and forwarding stopped ten model
  milliseconds early. With exact time H8 passed at 24499 and expired at
  24500. All scheduled route renewals completed.

The [replay](verify13.py) counted 52 accepted rounds, 24 refusals and
four older heads refused by durable state. The 168 unsuccessful probes
comprised 104 unavailable checks, 24 expirations and 40 policy denials.
The [repeat](repeat.json) reproduced the decisions with new inputs.
The two runs used 64 distinct public keys and 160 distinct challenges.

## Delay comparison

[Follow-up plan](delay-plan.md) at `0c7ab3f0ac36849a3200cfcd06ff07ef517bbd02`,
[code](delay13.py) at `0484abaa7f3c1b71e62eb0697f092f67adc3ffbc`.
The registry frame carrying H5 arrived at 10501 ms everywhere. Change
only when the four suppliers first see it and repeat for both withdrawal
directions. H4 was issued at 6000, so its 4500 ms lifetime had **1500 ms
left** at withdrawal. Stop the worker at offset 1 and probe cold.

| Reports starting at H5 | Successful offsets in ms for each withdrawn direction | Total across two paths |
| --- | --- | ---: |
| All report H5 immediately | None | 0 |
| Three report H5, one H4 until offset 750 | None | 0 |
| All report H4 until offset 750 | 0, 2, 749 | 6 |
| All report H4 until offset 1501 | 0, 2, 749, 750, 1499 | 10 |

Offset 0 is a probe after the model withdrawal event in the same tick.
No probe passed in that direction at offset 1500 or later. Once H5 was
installed the reverse direction worked on every path. The
[public traces](delayed/), [replay](verify_delay13.py) and
[repeat](delay-repeat.json) distinguish a signed but stale observation
from a wrong time. Neither the sampled offsets nor the fraction of
probes describe a production latency distribution. Measure propagation
and clock error under independent administration before proposing
a production deadline. Closing both directions also has an availability
cost when only one direction was withdrawn.

## Manufacturer exercise

Give the implementer only the input archive. The [manual](reader.md)
fully defines one stateless IXT3 calculation. The [cases](cases13.py)
cover 80 recorded rounds and 80 boundary and format controls. Eighty
inputs succeed and eighty are refused. The exercise deliberately
excludes ledger state, physical time and DATA authorization.

A separate internal agent received the manual alone and wrote a
[Node.js reader](manual/reader13.mjs). Its [first answers](manual/first.json)
matched the [Go reader](clock13.go) byte for byte and the Python
expectations on [160 of 160 inputs](manual/checked.json). The Go tests
also check 11000 small interval combinations against a coverage count.
All programs belong to one team. External authorship remains open.

The [exporter](kit13.py) produces two reproducible ZIPs. Compare the
[digests](kit.json) separately. Each implementer runs their own trusted
build locally. The reviewer keeps a clean copy of the input archive and
compares submitted JSON as data without running the vendor's software.
Preserve the first submission with its digest, build details and deviations.

## Reproduce

Use Python 3.13 with [pinned packages](../../bcp/requirements.lock),
Go 1.26 and Node.js 22 on macOS or Linux. Start in this directory.

```sh
set -eu
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
out=$(mktemp -d)
test -z "$(gofmt -l clock13.go clock13_test.go)"
go vet clock13.go clock13_test.go
go test -count=1 clock13.go clock13_test.go
go build -trimpath -o "$out/clock13" clock13.go
export CLOCK13="$out/clock13"
python3 -I -B -Werror::ResourceWarning -m unittest discover -s . -v
python3 -I -B repeat13.py "$CLOCK13" > "$out/repeat.json"
python3 -I -B repeat13.py "$CLOCK13" --delayed > "$out/delay-repeat.json"
python3 -I -B kit13.py "$CLOCK13" "$out/kits" > "$out/kit.json"
cmp kit.json "$out/kit.json"
for role in implementer reviewer; do
  unzip -q "$out/kits/bootstrap-013-$role.zip" -d "$out/$role"
done
python3 -I -S -B "$out/implementer/collect13.py" "$CLOCK13" "$out/go.json"
python3 -I -S -B "$out/implementer/collect13.py" "$PWD/manual/reader13.mjs" "$out/js.json"
cmp manual/first.json "$out/js.json"
cmp "$out/go.json" "$out/js.json"
python3 -I -S -B "$out/reviewer/judge13.py" "$out/implementer" "$out/js.json" > "$out/checked.json"
cmp manual/checked.json "$out/checked.json"
```

For new retained collections use `python3 -I -B run13.py "$out/base"`
and `python3 -I -B delay13.py "$out/variant"`. Run
`python3 -I -B verify13.py "$out/base" "$CLOCK13"` and
`python3 -I -B verify_delay13.py "$out/variant" "$CLOCK13"`.
The two repeat commands above already do this with private temporary
directories. Each repeat retains only a summary and digest. Its random
inputs cannot be reconstructed from that digest. Public records cannot
prove actual timing, termination, plaintext delivery or absence of other
traffic. All clock and registry choices here are research proposals.
