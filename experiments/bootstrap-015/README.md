# BOOTSTRAP-015 · Request a missing registry update

**The relay recovered the permitted direction without a scheduled push.**
It asked once for the specific signed checkpoint and installed the full
answer in 9.50 or 20.64 ms from issuance. With either the first request
or the first reply withheld it recovered on attempt two. With the
provider unavailable it stopped after three attempts and remained closed.

[BOOTSTRAP-014](../bootstrap-014/README.md) scheduled a complete update
700 ms after the short one on a known cache miss. Here only the receiver
knows whether it has the previous support. No timer at the provider
supplies a missing record. The local driver still configures the test
arms, controls the pipes and owns all roles.

## What was measured

[Plan](plan.md) at `33fbed99ad7b460304e3df9f2b8437f10811449d`,
[implementation](worker15.py) at `1befa26854cdaba864e72232017f95ea9fd72748`,
[accounting correction](verify15.py) at `772d95e29a3ae239fbb791147a168a85aba69b37`
and [retained evidence](evidence/) at `a91993ebf1dff7c7e47946cb56553ce9900860c2`.

Three local signers certified a change while six concurrent processes
checked DATA in both directions. Each deployment made 38 pairs of probes
per alternative. The two deployments revoked opposite directions and
reversed the order of the initial sends. Table counts combine the two
deployments. Times give the first and second deployment respectively.
Control sizes are **per path**, including frame headers and excluding
the local pipe framing, earlier setup and DATA.

| Initial delivery and intervention | Requests per path | Emitted bytes | Delivered bytes | Installation from issue, ms | Reverse probes held |
| --- | ---: | ---: | ---: | --- | ---: |
| Full IXU2 | 0 | 939 | 939 | 4.09 / 3.64 | 0 |
| IXD4 with cached support | 0 | 412 | 412 | 5.96 / 5.19 | 0 |
| IXD4 with empty cache | 1 | 1466 | 1466 | 20.64 / 9.50 | 0 |
| First request withheld | 2 | 1581 | 1466 | 268.99 / 265.94 | 6 |
| First answer withheld | 2 | 2520 | 1581 | 265.52 / 262.80 | 6 |
| Provider unavailable | 3 | 757 | 412 | no installation | 50 |

The [first replay](review.json) counted 912 probes and 16 requests.
550 probes sent a frame, 238 met an installed denial and 124 lacked
a current view. Signing and assembly took 318.90 and 310.58 ms. Three
frames in the affected direction went out on **each** path during that
interval. No withdrawn frame went out after issue in this run. The guard
can only respond once it has verified a change. The sampling interval
is 100 ms. Even the fast pull temporarily closed both directions for
18.55 and 7.18 ms. The [first repeat](initial-accounting/repeat.json)
sampled one blocked reverse probe on a fast pull and four sends during
issuance on some paths. The [new repeat](repeat.json) after correcting
the accounting used different keys and again conformed to the plan.

The [CSV](summary.csv) separates issuance, first verification, full
installation and first observed refusal. An empty installation field
means the record never arrived. On each silent path, the last 40
probes after the third request were all unavailable. A failed
lookup cannot authorize sending under H2.

## How to implement this experiment

1. Start from the local trust input and installed H2 in
   [the previous profile](../bootstrap-014/delta.md). Serialize the
   receiver with packet decisions. Authenticate H3 and durably retain
   its target before considering older support. A cache miss with H2
   installed leaves both directions unavailable, also after reopening
   the local store. A signature, storage or conflict error stops the trial.
2. On this specific outstanding H3, issue a signed [IXQ5](manual.md).
   Each attempt checks that the stored target is unchanged and the
   current view is still unavailable. Service inbound control before
   a pending timeout. Retry after at least 250 ms from the last send
   up to three total requests. The issuer sends no unsolicited fallback.
3. The [Go reader](query15.go) authenticates the 115-byte request
   against locally supplied bindings. The [source](query15.py) keeps
   the highest accepted attempt for this issued checkpoint per isolated
   path. Accept a higher value even if an earlier attempt never arrived.
   Supply the locally held full IXU2 only once for each advance.
4. The [receiver](worker15.py) checks that the answer matches its
   outstanding target. It runs the ordinary IXU2 checks on state, name
   proofs, history and time. Only a complete installation can restore
   the permitted direction. The [offline replay](verify15.py) independently
   checks the signed queries in Python, both ends of each exchange,
   the [event timing](timing15.py) and the existing BCP frames.

**Byte trade-off.** A cache miss now costs 412 + 115 + 939 bytes.
When there is no loss, the mean is `412 + (1 − p) × 1054` for hit
fraction p. This is smaller than 939 bytes only above 50% hits.
The actual hit rate and loss distribution are unknown. This is not a
latency comparison across real networks.

## Accounting correction

The [initial report](initial-accounting/review.json) and
[CSV](initial-accounting/summary.csv) counted a query seen by the loss
controller as received even when no provider processed it. This
overcounted delivery by 345 bytes on each silent path. The current
report splits delivered bytes into provider input and relay input,
and records the unserved bytes separately. It counts withheld
requests or responses only as emitted. The controller's observations
are retained in the traces. All timings, input hashes, emissions
and DATA outcomes are unchanged. Interpret the initial repeat's
silent-path byte counts with the same correction.

## Exercise for a manufacturer

Use [kit15.py](kit15.py) to generate the two ZIPs and check their
[digests](kit.json). Send the implementer package only. Keep the
reviewer package separate, retain the first answers and compare
submitted JSON without running a participant's code. The [C99 reader](manual/reader15.c)
was written by an internal agent given only the manual as technical
input. Its [initial results](manual/first.json) matched Go and the
independently checked Python expectations in [all 48 cases](manual/checked.json),
24 answers and 24 refusals. The exercise checks individual requests.
It does not evaluate a vendor's source policy, retries or packet path.

## Limits

Control traffic used local pipes, DATA used in-memory Ethernet links,
and interventions were deliberate omissions. The time source was a
single host's monotonic clock after synthetic setup. Go process startup
and serialized service across paths contribute to the observed times.
Public files cannot establish clock accuracy, actual loss, physical
delivery, unlogged output, independent operation or private decryption.

Requests for the same key, target and attempt are identical across lab
alternatives. The exercise assumes separate direct control links and
process-local attempt budgets. Public service, device restarts, changing
keys or name proofs and the arrival of another target during recovery
remain open. An exhausted budget has no automatic recovery here.

## Reproduce

From this directory use Python 3.13 with [pinned packages](../../bcp/requirements.lock),
Go 1.26, a C99 compiler, pkg-config and OpenSSL libcrypto. The repeat
checks the preserved run before collecting new data.

```sh
set -eu
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
out=$(mktemp -d)
test -z "$(gofmt -l query15.go query15_test.go)"
go vet query15.go query15_test.go
go test -count=1 query15.go query15_test.go
go build -trimpath -o "$out/query15" query15.go
cc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror manual/reader15.c $(pkg-config --cflags --libs libcrypto) -o "$out/reader15"
python3 -I -B kit15.py "$out/kits" > "$out/kit.json"
for role in implementer reviewer; do
  unzip -q "$out/kits/bootstrap-015-$role.zip" -d "$out/$role"
done
python3 -I -S -B "$out/implementer/collect13.py" "$out/reader15" "$out/c.json"
python3 -I -S -B "$out/reviewer/judge15.py" "$out/implementer" "$out/c.json" > "$out/checked.json"
python3 -I -S -B "$out/implementer/collect13.py" "$out/query15" "$out/go.json"
cmp "$out/c.json" "$out/go.json"
cmp kit.json "$out/kit.json"
cmp manual/first.json "$out/c.json"
cmp manual/checked.json "$out/checked.json"
export QUERY15="$out/query15"
python3 -I -B -Werror::ResourceWarning -m unittest discover -s . -v
python3 -I -B summary15.py > "$out/summary.csv"
cmp summary.csv "$out/summary.csv"
python3 -I -B repeat15.py "$QUERY15" > "$out/repeat.json"
```

For a new retained run, use `python3 -I -B run15.py "$out/base" "$QUERY15"`
then `python3 -I -B verify15.py "$out/base"`. Preserve failures.
The repeat command discards only its successful temporary trial.
