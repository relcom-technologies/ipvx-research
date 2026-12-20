# NET-001-L · Local state across process boundaries

## Result and scope

A [Python source](pipe_fixture.py) wrote signed records to three distinct
anonymous pipes. A read-only descriptor for the same unlinked marker file
went to each recipient. The controller closed its copies before the first
publication. It provided public pins, synthetic clocks, case inputs and
test barriers. No snapshot or decision was supplied to readers on the
control channel. Readers never requested a lookup from the publisher.

We ran the [procedure](pipe-method.md) on Darwin arm64. Each of four
placements completed 13 cases and 58 requests per recipient. All **696
recipient replies** agreed with the expected state, decoded sequence,
height and directional decisions. A fresh repeat produced identical
normalized steps. All 104 publisher public keys across both runs were
different. They belong to disposable processes of one operator.

| Reader at A | Reader at R | Reader at B | Cases per run | Replies per run |
| --- | --- | --- | ---: | ---: |
| Go | Python | Python | 13 | 174 |
| Python | Go | Python | 13 | 174 |
| Python | Python | Go | 13 | 174 |
| Go | Go | Go | 13 | 174 |

The [first report](pipe-first.json) stores actions and the common reply
once per case, together with all publisher public keys. A reply is included
only after all three recipients match. The controller also compares all
placements. Recorded times for publish are seconds from the test origin.
A request contains start and finish in nanoseconds, final UTC adjustment
in seconds, requested and saved checkpoint indices. Index 0 is an absent
point. Indices 1 through 4 correspond to heights 132, 164, 196 and 228.
The reply includes the last **decoded** height even when the view is
unusable. See the [reader interface](pipe-exercise.md).

## Observations

| Event | Decision |
| --- | --- |
| First point, height 132 | Both paths authorized, each cost 2 |
| B to A withdrawn at height 164 | Forward only |
| R to B withdrawn at height 196 | Both denied by policy |
| Key replacement at height 228 | Both KEY_REVOKED with the initial point, both POLICY_DENIED with the latest alone |
| Marker advanced while the three readers paused | All reported STATE_UNAVAILABLE with sequence 1. The next local read accepted sequence 2 and denied the reverse path |
| First two publications left queued | First and second points were paired with the latest policy. A missing requested point gave FINALITY_REQUIRED. A missing saved point gave STATE_UNAVAILABLE |
| Eight identical snapshots under successive record numbers | Sequence 8 accepted. The probe time remained unchanged and access ended after six seconds |
| Nine queued records | Refused before consuming the first record, sequence 0 |
| Stable marker and writer EOF | STATE_UNAVAILABLE even though the previous record was still young |
| Publisher stopped after each of writes 1, 2 and 3 in separate runs | The marker was empty. No old permission was available before or after process exit |
| Clock changed by six seconds during decoding | TIME_UNTRUSTED, still closed on the next query |
| Required read unavailable at 20 seconds | No old permission. STATE_STALE on expiry of height 228 at 1,753 seconds |

The lease was usable at exactly six seconds and unavailable one nanosecond
later. A fresh publication restored use. A record already too old at
admission closed the instance instead. With initial age 1795 seconds, a
separate test crossed header expiry during a query. The deadline was
checked again after decoding.

Per recipient and placement, 18 requests obtained a usable view, 35
returned STATE_UNAVAILABLE, two STATE_STALE, two TIME_UNTRUSTED and one
FINALITY_REQUIRED. A usable view can still deny either path. The sender
was stopped by the controller in 12 runs per series. The interrupted
publication tests check absence of a grant with an empty marker. Only
the separate stable-marker test isolates EOF. The pause in the interleave
case occurs after the non-consuming descriptor check and before rereading
the marker. It does not cover every possible scheduling order.

## Reproduction

The [driver](pipe_compare.py) starts the [Python reader](pipe_companion.py)
and the [Go reader](publication_pipe.go) with a [test entry point](publication_pipe_test.go).
The Go command reuses the unmodified [transcript implementation](publication.go).
The two small wrappers select the OS calling convention for
[Darwin](publication_pipe_darwin.go) and [Linux](publication_pipe_linux.go).
Both perform a zero-timeout readiness check. The reader validates the
file types, access modes and descriptor range before announcing readiness.

After installing the [test dependencies](../../.github/workflows/net-001-l.yml)
from the root of the repository, run the following in a POSIX shell.
The first command runs all four placements with fresh signing keys and
checks them against the first report. The second runs the static replay
and eight control cases. The temporary directory and cache are private.

```sh
(
  set -eu
  df -h /
  test "$(df -Pk / | awk 'END {print $4}')" -ge 5242880
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  export GOCACHE="$tmp/build" TMPDIR="$tmp" GOPROXY=off GOTOOLCHAIN=local
  d=experiments/bcp02-net-001-l
  python3 -B -m unittest discover -s "$d" -p test_pipe_compare.py -v
  df -h /
  test "$(df -Pk / | awk 'END {print $4}')" -ge 5242880
  cd "$d"
  go test -count=1 -v publication.go publication_pipe.go \
    "publication_pipe_$(go env GOOS).go" publication_pipe_test.go publication_replay_test.go
  go clean -cache
)
```

If a host cannot queue eight or nine complete 1041-byte records, the
driver lists the missing burst cases. Compare only executed cases and
report any omissions. The observed Mac runs had no capacity omissions.
The [regression tests](test_pipe_compare.py) check the preserved result,
the interleave and deadline decisions, source identities and a fresh run.

## Operating systems and evidence

The [supplementary replay](publication_replay_test.go) wrote the 562
requests from the [prior recording](../../data/reader-exercise/publication-input.txt.gz) through
local pipe and marker fixtures on both Darwin arm64 and Linux arm64.
The output SHA-256 on both systems was
`6e34c7daefdbcd660db12daa81f70997531fa87cbec7909ab58ca8fbba2002d2`.
Both passed the [eight extra controls](pipe-platform.md). The Linux
runtime was a local container with a static test binary, the compressed
recording, temporary memory storage and no network or host mounts.
Linux amd64 was cross-compiled and vetted only. The Linux tests used
a Go writer of recorded bytes in the same process as the receiver.
The four-process runs used a Python publisher on macOS only.

| Artifact | SHA-256 |
| --- | --- |
| First report | `5b7412b1b416b7b7d5029ecaaf7a4111aac16cb0f6e5f2543d1bf3b3624f1e96` |
| Repeat report | `8b7aab18b87b46ad15fb2dab66a18865dadc279514aad5b42b00320ac20321c9` |
| Shared normalized steps | `3292ec8e1ddb5cdebbd4721483396cc6714247849afa56ccd0ed5561e603dfd8` |
| EVM fixture | `a932acf182e4b27157140d812070333f40406acc8f25da2f5a996ea3d1649cc5` |
| Go pipe implementation | `b39945862a3c893bf140b66bae9b6bda29eb38f6ffb1eaae341b6b1a3e53d03f` |
| Interface before clarifying launch and empty-marker rules | `e9bf2f815ec066ee859c7545c36eda6486549e3910b52a371ebc76d260be8c98` |
| Linux arm64 test executable | `63f0e28b39069976f3ed0ca421f3f705bd8b2b18e167d149e8c3a9adfb50cf3c` |

Base `3d2364af7b5eb5bcb0fd85cf547d68e68b026f89`. Toolchain Go
1.26.4, Python 3.13, Node.js 22.20.0. The capture, capture reads,
registration and inclusion helpers from draft revision
`096cb609a92485418647614748aa17fb60a3a1c6` reproduced the same EVM
fixture digest. This targeted comparison does not cover that draft's
complete registry binding or arbitrary assigned node identifiers.

The process matrix used setup T, integral UTC seconds and synthetic
registry transitions. All three readers made state queries for the same
two paths. They did not forward packets. This test does not measure live
finality, end-to-end withdrawal latency, production isolation, or
independence from an operator. NET-001-L remains NOT_RUN.
