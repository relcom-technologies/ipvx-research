# STREAM-018 · A queued frame meets a local decision

Can one participant stop a retry when seven others still allow it?
In this experiment one queue stopped release in all 18 planned refusal
cases. Four controls completed. In **all 22 trials** the first transfer
had already delivered the correct 43,520-byte file. Losing its final
acknowledgement left the sender waiting. Denying a later retry cannot
recall a delivered file.

The [plan](plan.md), [local byte contract](profile.md), [cases](cases.json)
and [expected answers](expected.json) were frozen at
`d43773e83a9c5f99b4530e5a801617dda1835026`. The [driver](run18.py),
[C99](gate18.c) and [Go](gate18.go) responders and verification code
ran at `f6a7c78a678f2ba73db019b5fd1d3ef91de88863`.
See [build fingerprints](build.json), [gate fingerprints](gates.json),
[raw records](evidence/), [replay](observed.json) and [comparison](bench.json).

## What happened

Each trial used the [STREAM-017](../stream-017/README.md) fixture of
42 identities and 52 links. The original path lost the digest ACK.
A 20-node site went offline. After five signed route exchanges, the
sender retried the last two blocks on the alternate path at 8.6 s.
There were two file processes and twelve C relay instances. Eight
separate processes on the alternate checked release over private
pipes. Every position used C in one direction and Go in the other.
Each had its own simulated clock and authenticated registry view.
One [driver](local18.py) scheduled all eight readers.

| Decision while the item waited | Trials | Sender confirmed | Local result |
| --- | ---: | ---: | --- |
| Unchanged view or one full microsecond left | 4 | 4 | Released |
| 999 ns left or already stale | 4 | 0 | STATE_STALE |
| Lost time trust | 2 | 0 | TIME_UNTRUSTED |
| Mandatory read failed at relay or endpoint | 8 | 0 | STATE_UNAVAILABLE |
| Signed withdrawal reached a relay | 4 | 0 | POLICY_DENIED |

Each refusal closed its own queue. At the same tick the other seven
checks still succeeded. Twelve refusals affected DATA and six affected
the returning ACK. Ten receiver processes finished successfully,
including all six ACK refusals. Every trial reopened and compared the
file. These counts describe the selected cases and cannot estimate
a delivery rate.

In `last` a relay had 1,000 ns left at the decision and allowed the
frame. In `fraction` 999 ns rounded down to zero whole microseconds.
The sender in `last` accepted the ACK at 8,959,679 µs on its own
clock after the relay had passed it at 8,600,000 µs. A later decision
at an endpoint cannot extend a relay deadline. This test exercises
rounding with synthetic samples. It does not measure hardware timing.

The fixture issued a withdrawal at 3.5 s. Only the two `notice-*`
modes delivered it to the designated reader. Controls continued on
the older view while its age allowed use. Renewing a route does not
prove that every participant has learned of a withdrawal.

## Reproduce the checks

Use Python 3.13 with the [adapter dependencies](../../adapters/bcp02/requirements.lock),
Go 1.26, a C99 compiler, pkg-config and OpenSSL development files. From this
directory use new absolute paths. The retained replay checks 8,580 control
frames, 6,188 file-frame crossings (7,913,720 Ethernet bytes), 1,290 file
worker exchanges and [2,012 local commands](audit_native18.py), 1,006
per language. It reconstructs 390 holds and 372 successful releases.
The [negative tests](test_replay18.py) change private copies.

```sh
set -eu
work=$(mktemp -d)
python3 -I -B verify18.py "$PWD/evidence" > "$work/observed.json"
cmp observed.json "$work/observed.json"
python3 -B -m unittest discover -s . -v
python3 -I -B build18.py "$work/tools"
python3 -I -S -B bench18.py "$work/tools" "$work/answers" > "$work/bench.json"
cmp bench.json "$work/bench.json"
```

A fresh private series changes session keys and captures. Keep the
first records and compare the deterministic summaries.

```sh
python3 -I -B run18.py "$work/tools" "$work/new"
python3 -I -B verify18.py "$work/new" > "$work/repeated.json"
cmp observed.json "$work/repeated.json"
```

## External exercise

Both responders matched the [Python model](model18.py) for all 151
histories, including 459 complete requests, 16 truncated endings and
all ten result codes. These are project implementations. To test
another implementation, use [the exporter](export18.py) from a clean
Git checkout with Python 3.13 and its standard library.

```sh
work=$(mktemp -d)
python3 -I -S -B export18.py "$work/stream-018-inputs.zip" "$work/stream-018-review.zip"
```

Give only the input ZIP to the implementer. It contains instructions,
the contract, cases, an empty template and an unsigned inventory.
Record the first submitted JSON and its SHA-256 before revealing
expected answers. Keep retries separate. Follow `START.md` in the
review ZIP to verify the exact input archive and compare the data
offline without executing submitted programs. These kits leave the
[nine earlier comparisons](../interop-001/README.md) unchanged.

| Archive from the measured code revision | SHA-256 |
| --- | --- |
| stream-018-inputs.zip | `6183614c0dac6c4c846c775a746914a21d651c4856d360b2dccd248b6ab0b1a3` |
| stream-018-review.zip | `ac104c2c677f71f30c81fd421f0611f10ebf9ac1c6ba0fcd871810b148f23988` |

The exporter embeds HEAD. Later commits produce a different archive
identity even when the exercise bytes remain unchanged.

## Limits

One host and one scheduler, fixture keys and selected read outcomes.
The replay checks consistency and cannot attest to an operator's
identity or the existence of a temporary file. No live registry,
outside implementation, physical router, real link or independent
operator was exercised. The next deployment question is what happens
between the last local check and actual egress on separate devices.
The gap until a new view becomes visible still needs measurement.
