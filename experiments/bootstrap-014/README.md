# BOOTSTRAP-014 · How quickly does a relay stop forwarding?

**The first refusal depends on when the relay learns about a change.**
If the complete signed update is available, sending it immediately kept
the reverse direction working. An early notice also stopped the withdrawn
direction but held up valid reverse traffic until installation. With a
usable local copy of the preceding evidence, a 412-byte change reproduced
all 939 bytes of the signed update and kept the reverse path open.

These are two timed comparisons on one macOS arm64 host. The control
link used local pipes. The BCP actors used in-memory Ethernet links.
The operator chose the delays and owned all roles. Neither the host
clock nor any network configuration was changed. No live registry,
physical interface or independent operator took part.

## What was measured

[013](../bootstrap-013/README.md) placed probes on a simulated timeline.
Here each [child process](worker14.py) starts with a synthetic H1 and H2
setup. The live portion begins at a shared monotonic origin. The
[driver](run14.py) asks the three selected local witnesses to sign H3
while all four alternatives keep probing. The issuer returns two
complete frames, one per relay. This experiment measures that local
operation. It does not measure blockchain finality.

For each comparison the first deployment withdraws 1 to 2 through
relay 3. The second withdraws 2 to 1 through relay 4. Each alternative
gets a separate ledger, endpoints, relay and fresh sessions with the
same device credentials as the other alternatives in that deployment.
Across both deployments each comparison has 608 probes, 38 pairs per
path. The initial held ticket on each path is separate. The BCP elapsed
clock advances in integer milliseconds. Both directions are probed
serially every 100 ms. A control record can be handled between pairs.

The [CSV](summary.csv) gives actual times for each retained run in
microseconds, truncated from reported nanoseconds. It separates three
events often conflated in revocation figures.

1. **Request** starts local signing. In the 16 paths recorded across the
   two comparisons, each path sent three packets in the affected
   direction during signing. This interval precedes the new certificate.
2. **Issuer return** means all three votes have been collected and the
   two addressed updates constructed. The late counts below start here.
   A send is counted when the frame enters the local memory sink.
3. **First refusal** is the end of the first refused DATA probe in the
   withdrawn direction. Sampling contributes to this delay. The actual
   registry verification and installation times are reported separately.
   No withdrawn frame reached the sink after the first verified change.

## Early notice

[Plan](plan.md) at `f1e75f5eb3ecb426ad5eda69aee65562095fcb4e`,
implementation at `bb765a3330c0cd945043e4ace81436f0ead725f5` and
[retained run](evidence/) at `42ad547bf96247295930832526178e91dcc88b5c`.
The full H3 was already available. Waiting 700 ms was an imposed
control. A 379-byte IXN4 carries the signed certificate alone.
The first notification commits the new target and the path reopens
its database. A duplicate cannot reopen the old grant. A missing
first notice is modeled by withholding it at the sender.

| Delivery | Control bytes per path | Late sends | Reverse probes held | First refusal after issuer return, ms | First refusal after request, ms |
| --- | ---: | ---: | ---: | --- | --- |
| Full update immediately | 939 | 0 | 0 | 33.62 / 28.18 | 354.42 / 354.26 |
| Full update after 700 ms | 939 | 14 | 0 | 734.56 / 733.59 | 1055.37 / 1059.66 |
| Notice, duplicate at 200 ms, full at 700 ms | 1697 | 0 | 14 | 33.13 / 26.07 | 353.93 / 352.14 |
| First notice omitted, retry at 200 ms, full at 700 ms | 1318 | 4 | 10 | 234.98 / 228.13 | 555.78 / 554.20 |

Counts combine both withdrawal directions. Times in each cell are for
the first and second deployments respectively. Byte counts include
the Ethernet-format headers and exclude the private pipe framing.
The [review](review.json) counted 402 delivered frames, 158 policy
denials and 48 unavailable checks. The [repeat](repeat.json) reproduced
the counts with different timings. This comparison shows the effect of
early delivery. It cannot attribute a speed advantage to the notice size.

## Reusing verified evidence

[Follow-up plan](delta-plan.md) at `8bed912e3d903c22759cad1d3d31b4d5f031d874`
and [implementation](delta14.py) at `b053670b493b744191bda7cedfb1ddade484701b`.
The fixed H2 to H3 transition changes only a permission. Both previous
device-pair bytes and name proofs remain usable. The [IXD4 format](delta.md)
carries a certificate, selector and cache hint. A receiver verifies
the signed target first, then checks the previous record and all
supporting material. Only the ordinary IXU2 installation can restore
permission. A [separate check](independent14.py) matches reconstructed
bytes against the issuer's original full frame.

| Delivery | Control bytes per path | Late sends | Reverse probes held | Complete installation after issuer return, ms |
| --- | ---: | ---: | ---: | --- |
| Full update immediately | 939 | 0 | 0 | 2.31 / 2.27 |
| IXD4 with previous record | 412 | 0 | 0 | 3.98 / 3.68 |
| One IXN4 then full update | 1318 | 0 | 14 | 711.22 / 711.27 |
| IXD4 without previous record then full update | 1351 | 0 | 14 | 711.22 / 711.27 |

In these [records](compact/) a cache hit saved 527 bytes and took
longer to verify than the immediate full update. A miss cost 412 extra
bytes. The [review](compact-review.json) and [repeat](compact-repeat.json)
each counted 380 deliveries, 172 policy denials and 56 unavailable
checks. The controller schedules the full fallback on known misses.
A receiver-driven recovery request, changing names and key rotation
remain open. These observations establish no production bounds.

## Manufacturer exercise

[IXN4](manual.md) specifies how to authenticate one notice from local
pins. The [portable examples](cases14.py) use previously published
013 chains. A separate internal agent received only the manual and
wrote the [C99 reader](manual/reader14.c). Its [first answers](manual/first.json)
matched the [Go reader](notice14.go) and Python expectations on
[all 56 cases](manual/checked.json), 28 accepted and 28 refused.
The C builds used OpenSSL 4.1.1 and 3.6.4 locally. The portable
positive cases use three signatures. Separate unit tests exercise
four signatures as well. These readers are internal work. This
exercise does not test the vendor's ledger, IXD4 or packet processing.

Verify the [archive hashes](kit.json). Send the implementer ZIP only.
Keep extracted directories clean and write builds and responses outside
them. The implementer runs their own trusted reader. The reviewer
compares submitted JSON without executing the author's software.
Retain first answers and build details before sharing expected outputs.

## Reproduce

Use Python 3.13 with [pinned packages](../../bcp/requirements.lock),
Go 1.26, a C99 compiler, pkg-config and OpenSSL libcrypto. Start here.
The [offline checker](verify14.py) verifies the signed [registry](chain14.py),
BCP traffic and [timing relationships](timing14.py). The repeat commands
validate both retained reports before their respective fresh collections.
New counts can vary with scheduling. New public frames from those
temporary repeats are discarded after verification.

```sh
set -eu
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
out=$(mktemp -d)
test -z "$(gofmt -l notice14.go notice14_test.go)"
go vet notice14.go notice14_test.go
go test -count=1 notice14.go notice14_test.go
go build -trimpath -o "$out/notice14" notice14.go
export NOTICE14="$out/notice14"
python3 -I -B -Werror::ResourceWarning -m unittest discover -s . -v
python3 -I -B summary14.py "$NOTICE14" > "$out/summary.csv"
cmp summary.csv "$out/summary.csv"
python3 -I -B repeat14.py "$NOTICE14" > "$out/repeat.json"
python3 -I -B repeat14.py "$NOTICE14" --compact > "$out/compact-repeat.json"
cc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror manual/reader14.c $(pkg-config --cflags --libs libcrypto) -o "$out/reader14"
python3 -I -B kit14.py "$out/kits" > "$out/kit.json"
for role in implementer reviewer; do
  unzip -q "$out/kits/bootstrap-014-$role.zip" -d "$out/$role"
done
python3 -I -S -B "$out/implementer/collect13.py" "$out/reader14" "$out/c.json"
python3 -I -S -B "$out/reviewer/judge14.py" "$out/implementer" "$out/c.json" > "$out/checked.json"
python3 -I -S -B "$out/implementer/collect13.py" "$out/notice14" "$out/go.json"
cmp "$out/c.json" "$out/go.json"
cmp kit.json "$out/kit.json"
cmp manual/first.json "$out/c.json"
cmp manual/checked.json "$out/checked.json"
```

For retained new records use `python3 -I -B run14.py "$out/base"`
and `python3 -I -B run14.py "$out/change" --compact`. Replay with
`python3 -I -B verify14.py "$out/base" "$NOTICE14"` and
`python3 -I -B verify14.py "$out/change" "$NOTICE14" --compact`.
Preserve any collection error. Public data cannot independently
establish timing, process isolation, absence of unlogged output or
the receiver's plaintext checks. The only traffic keys in the
published evidence are public.
