# BOOTSTRAP-016 · Recover across process stops and a relay key change

**A restarted relay kept the withdrawal and the number of attempts
already spent.** When a newer signed notice arrived before the earlier
reply, the earlier reply filled the history gap. Traffic stayed closed
until the relay installed the newer record with its preapproved key pair
and had fresh time evidence for that record.

[Plan](plan.md) at `09989442df3b9f952c2bbf8e05428548609bf9c1`,
[implementation](run16.py) at `855d4c70f9920b071931fe82389f82114f196d47`,
[retained observations](evidence/) at `1d0fb323f1bd6763ac2e3bb5e0d6c0bc7b77730c`.
The experiments use disposable local identities, simulated time and
actual child process stops. There is no live registry or network.

## Observations

Each row describes **one** direction. The same schedule was run twice,
first withdrawing 1 to 2 through relay 3 and then 2 to 1 through relay 4.
Each row starts with a new database and provider counters. H3 withdraws
one direction. H4 keeps the withdrawal and changes the relay's two keys.

| Alternative | Forced restarts | Attempts seen by provider | Active path checks | Closed checks | Last state |
| --- | ---: | --- | ---: | ---: | --- |
| control | 1 | H3 #1 | 2 | 1 | H3 ready |
| reserved | 2 | H3 #2 | 1 | 0 | H3 ready |
| spent | 2 | H3 #1, #2, #3 | 0 | 1 | H2 installed, H3 missing |
| late | 3 | H3 #1, H4 #1 | 2 | 2 | H4 ready |
| refetch | 1 | H3 #1, H3 #2, H4 #1 | 1 | 1 | H4 ready |

The [first report](review.json) covers ten trials and 156 events.
There were 22 durable reservations, 20 signed requests and 8 withheld
answers. Two reservations disappeared with the worker before transmission.
The 18 restarts discarded all transient time estimates and any unspent
permission to send. Four old time reports and four checks of the retiring
request under the new key were refused. These latter checks are local
controls and excluded from the request count.

In the spent alternative the two stops follow the first and third
requests. Attempts two and three occur in the same process. In refetch
only the first H3 answer is withheld.

In 12 active checks the worker established two new adjacent sessions,
learned routes, delivered the allowed plaintext over two DATA frames and
observed the original sender refuse the withdrawn direction before DATA.
A separate policy check on that otherwise usable path returned
`POLICY_DENIED`. Six of the 12 deliveries used the new relay keys.
Ten additional checks stopped at the closed worker gate. They did not
produce packet traces. No packet loss rate or recovery latency was measured.

## Recovery rule under test

* The [store](store16.py) uses a single SQLite writer. A signed notice
  raises the target. Installation advances one record at a time. The
  worker revalidates the signed history and provisioned key bindings on
  reopen. A trusted local policy pins the new signing and encryption
  keys together before the experiment.
* Each signed round uses a fresh 32-byte challenge and four separate
  local signing processes. The [fixed schedule](steps16.py) supplies
  identical intervals and zero round-trip time. No clock estimate survives
  a restart. The floor and most recent attested identity persist.
* Before sending, spend one of three attempts for the missing checkpoint
  and persist a deadline 250 ms beyond the current upper bound. Only
  the immediately following send at the same tick may use that reservation.
  In the reserved alternative the new lower bound of 4269 ms is too early.
  At 4270 ms attempt two is available. The spend survives a lost process
  even if nothing reached the provider.
* Once H4 is announced the provider expects the new key for both heights.
  A captured H3 request is checked against the new binding before duplicate
  suppression. In the refetch alternative a newly signed request for
  missing H3 retains attempt number two. The provider has already verified
  H4. The worker does not receive its full record until the scheduled step.
* A fresh H4 time report and the H4 notice alone cannot enable traffic.
  H3 must be installed before H4. [H4 verification](rotation16.py)
  preserves both name proofs and the withdrawal, requires a new epoch
  on the relay and incident edges and keeps the other device keys fixed.
  The H4 commitment has an experimental schema distinct from STACK-001.

## Exercise for a manufacturer

The [interface](manual.md) specifies one transition from locally verified
H3. Its fixed inputs include the local profile, old frame and separately
approved pin. The Go and C programs check equality to the trusted name
proofs. Python also reconstructs those proofs. A successful answer identifies
the new checkpoint. The caller still owns continuity before H3, authorization
of the successor, durable state, time, retries and packet admission.

The [builder](kit16.py) produces two [digest-bound archives](kit.json).
Give just the implementer archive to the developer. Keep the reviewer
archive separate and compare the first results as data. The C99 reader
was written by an internal agent given the manual without the other
readers or cases. Its [first retained answers](manual/first.json) agree
with Go and Python on [48 examples](manual/checked.json), two valid and
46 rejected. The [fresh parity check](parity16.py) also checks signed
alternatives outside that fixed set. All implementations belong to one
team. An external implementation is still required.

## Reproduce

From this directory use Python 3.13 with [pinned packages](../../bcp/requirements.lock),
Go 1.26, a C99 compiler, pkg-config, OpenSSL libcrypto and unzip.

```sh
set -eu
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
out=$(mktemp -d)
test -z "$(gofmt -l fourth16.go fourth16_test.go)"
go vet fourth16.go fourth16_test.go
go test -count=1 fourth16.go fourth16_test.go
go build -trimpath -o "$out/query15" ../bootstrap-015/query15.go
go build -trimpath -o "$out/fourth16" fourth16.go
cc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror manual/reader16.c $(pkg-config --cflags --libs libcrypto) -o "$out/reader16"
python3 -I -B kit16.py "$out/kits" > "$out/kit.json"
for role in implementer reviewer; do
    unzip -q "$out/kits/bootstrap-016-$role.zip" -d "$out/$role"
done
python3 -I -S -B "$out/implementer/collect13.py" "$out/reader16" "$out/c.json"
python3 -I -S -B "$out/reviewer/judge16.py" "$out/implementer" "$out/c.json" > "$out/checked.json"
python3 -I -S -B "$out/implementer/collect13.py" "$out/fourth16" "$out/go.json"
cmp "$out/c.json" "$out/go.json"
cmp kit.json "$out/kit.json"
cmp manual/first.json "$out/c.json"
cmp manual/checked.json "$out/checked.json"
python3 -I -B -Werror::ResourceWarning -m unittest discover -s . -v
python3 -I -B parity16.py "$out/fourth16"
python3 -I -B parity16.py "$out/reader16"
python3 -I -B verify16.py evidence "$out/reader16" > "$out/replay.json"
cmp review.json "$out/replay.json"
python3 -I -B repeat16.py "$out/fourth16" "$out/query15" > "$out/repeat.json"
```

[Replay](verify16.py) reconstructs the events and durable counters
without launching the worker. It verifies the complete signed clock
statements, query credentials, public packet evidence and each result.
It shares the history and BCP primitives with the experiment.
[Repeat](repeat16.py) first checks the preserved evidence. It then
runs fresh workers and checks key, challenge, profile, session, packet
and stream separation. The [retained repeat report](repeat.json)
contains aggregates and digests. Each of the two [Linux VM
collections](portability/README.md) retains all 12 public files for
cross-host replay, including fresh frames. All three hosts were
operated by one team.

## Boundaries

The driver owns all roles and supplies the credentials over private pipes.
It controls input order, outages, time values and key activation. The
same old credentials are available to the fixture after restart. Key
erasure and independent issuer or clock administration were not tested.
A forced process stop happens between acknowledged commands with the
database intact. Storage rollback, physical power loss and concurrent
writers remain open. The public evidence cannot prove actual process
death, decryption, clock accuracy or the absence of unlogged output.
Further tests need a real device, external implementations and separate
operators. No change to network admission or deployment status follows.
