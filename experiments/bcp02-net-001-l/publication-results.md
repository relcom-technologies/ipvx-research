# NET-001-L · Reading a local signed publication in two languages

## Hand out the exercise

Give the external team the [implementer ZIP](../../data/reader-exercise/implementer-v1.zip).
It contains the English specification and a gzip file with the input transcript.
The team chooses its language, decompresses the input, and feeds the bytes
to its reader on standard input. Save the first raw standard output, the
program revision, authorship, build command and operating system. Record
ambiguous instructions or deviations alongside that first result.

The reviewer receives the [reviewer ZIP](../../data/reader-exercise/reviewer-v1.zip)
and a copy of the team's saved output. After unpacking the two ZIPs in a
working directory, verify the uncompressed input SHA-256 against
`public_sha256` in `publication-result.json`. Compare the saved submission
byte for byte, including the final LF:

```sh
d=data/reader-exercise
gzip -dc "$d/publication-input.txt.gz" | shasum -a 256
cmp "$d/publication-expected.txt" first-output.txt
```

A matching result covers the 562 local state queries in this revision.
Document authorship and operating responsibility separately. The
[project rights statement](../../README.md#content-and-dependency-rights)
remains applicable.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Implementer ZIP | 42,844 | `9a0f6c7bcda9d30f5bddc8cf1297852cebe814c023c9133d4e575fe49b3d2020` |
| Reviewer ZIP | 15,388 | `586dea3c146dfa103a829ba612c9ff47a139e56d9f437d76a8647cfc875b705c` |

Both archives contain files from commit
`aaad5da33e54040c5f93b29473159d1e3e129ab9`. We downloaded the four files and
the reference reader anonymously at that revision, built the reader outside
the checkout with Go 1.26.4 and module downloads disabled, and matched every
output byte. To reproduce the archives in a working directory containing
that Git object, run these commands with new output filenames:

```sh
rev=aaad5da33e54040c5f93b29473159d1e3e129ab9
d=data/reader-exercise
git archive --format=zip -0 "$rev" -- "$d/publication-exercise.md" "$d/publication-input.txt.gz" > implementer-v1.zip
git archive --format=zip -0 "$rev" -- "$d/publication-expected.txt" "$d/publication-result.json" > reviewer-v1.zip
```

## Reproduce the comparison offline

For an implementation from the description alone, start with the
[exercise](../../data/reader-exercise/publication-exercise.md) and [input](../../data/reader-exercise/publication-input.txt.gz).
The public test data came from a local publisher. No private key, account,
chain client, repository service or network is required to answer. Use
your own implementation to read the decompressed bytes on standard input.
Record the source revision, authorship, dependencies and first answer
before looking at the [expected lines](../../data/reader-exercise/publication-expected.txt).
Compare the complete output including the final LF. The [row index](../../data/reader-exercise/publication-result.json)
identifies each scenario by its first **output** line, counting from one.
A failed attempt or ambiguous rule should be recorded with the original
output and the first differing line. Keep all private material out of reports.

The following example uses the [Go reader](publication.go) from the root
of this repository. It needs Go 1.26, gzip and a POSIX shell. Use a
fresh private cache. The build has no third-party imports.

```sh
(
  set -eu
  df -h /
  test "$(df -Pk / | awk 'END {print $4}')" -ge 5242880
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  export GOCACHE="$tmp/build" TMPDIR="$tmp" GOPROXY=off GOTOOLCHAIN=local
  d=experiments/bcp02-net-001-l
  go build -trimpath -o "$tmp/read" "$d/publication.go"
  gzip -dc "data/reader-exercise/publication-input.txt.gz" > "$tmp/input"
  "$tmp/read" < "$tmp/input" > "$tmp/answer"
  cmp "data/reader-exercise/publication-expected.txt" "$tmp/answer"
  go clean -cache
)
```

To regenerate the exercise from synthetic registry inputs, use the
[NET-001-L test dependencies](../../.github/workflows/net-001-l.yml) and
run `python3 -B -m unittest discover -s experiments/bcp02-net-001-l -p test_publication_transcript.py -v`.
The [generator](publication_trial.py) captures one copy of each public record
after checking that all three pipe writes agree. Each recipient uses the
original [Python reader](state_pipe.py). The generator also replays the
public input through a separate pipe and compares both path decisions with
the [state checks](../../bcp/state.py). The [tests](test_publication_transcript.py)
exercise the stored input and a fresh publisher. Compare **decisions**
across runs. A new local signing key changes the public inputs.

## First comparison and repeat

The [procedure](publication-method.md) used the December 20 timing trace
for the first scenario and a separate local EVM for the two cumulative
change scenarios. Only the probe timing and empty-selection spans came
from the observation. The synthetic full selection was assigned the same
time as the empty check. The model added no delay for the five additional
batches. No chain reads or packet transfers took place in this exercise.

All 562 answer lines matched byte for byte on the first attempt.
The repeat used six new publisher keys. Both assignments of node IDs
and the permuted rule order gave the expected directional decisions.
The public input deliberately repeats setups for rejection tests. One
fixed, unrelated key in a negative control was common to both runs.

| Requested state | Rows | Interpretation |
| --- | ---: | --- |
| ACCEPT | 477 | Both paths permitted on 465 rows, forward only on 4, both denied by policy on 6 and both rejected after key change on 2 |
| STATE_UNAVAILABLE | 41 | 8 initial requests, 24 pending publications, 1 expired local lease and 8 control requests |
| STATE_STALE | 38 | 37 expired first checkpoints and 1 adjusted clock deadline |
| FINALITY_REQUIRED | 2 | One evicted checkpoint and one unknown checkpoint |
| STATE_CONFLICT | 2 | Repeated signed sequence at an advancing marker, then a second request |
| TIME_UNTRUSTED | 2 | Excessive clock discrepancy, then a second request |

The 480 rows of the first scenario come from 244 requests for the latest
state and another 236 for its pairing with the first checkpoint. The three
Python consumers agreed. These are counts of requests, not independent
observations of the network.

In each EVM scenario the 24 local contract operations produced four
states. We applied these same four states in two selection orders.
At each change all three consumers were queried after each of the three
pipe writes while the shared marker was empty. No view was available.
After commit, the following answers applied to the first checkpoint
paired with the latest one.

| Latest local state | A to B through R | B to A through R |
| --- | --- | --- |
| Initial | OK/2 | OK/2 |
| B to A withdrawn | OK/2 | POLICY_DENIED |
| R to B also withdrawn | POLICY_DENIED | POLICY_DENIED |
| A key also rotated | KEY_REVOKED | KEY_REVOKED |

With both points taken after rotation, the key epochs agree but both
withdrawals still apply. The result is POLICY_DENIED in both directions.
No view or permission from an earlier step was reissued during a pending
publication.

A lease still worked at exactly six seconds. One nanosecond later it was
unavailable and the next valid publication restored use. The clock
control tested the **adjusted** deadline. The initial age was 1795 seconds.
A positive two-second correction followed by a return to the earlier
offset brought the first invalid instant to four seconds from startup.
The peak-based age was then 1801 although the current UTC age was 1799.
The original unadjusted deadline is covered by the [archived-window replay](refresh_replay.py).

The foreign-selection and foreign-key controls each keep the mismatched
setup on a second request. Neither control alone proves error persistence.
A separate regression uses two genuine first records with the same signed
body but different publishers. After a signature from the wrong publisher,
the intended record must remain unusable until reset. This regression is
outside the 562 rows.

## Provenance and limits

The Go agent received the numeric and binary exercise plus the T assignment
before comparison. The parent prepared the Python driver, formatted Go
and ran both. Both agents worked for one operator. This establishes
local agreement on the specified cases only. The reader does not authenticate
the setup itself, verify consensus, implement the full live pipe protocol,
or establish interoperability with a third-party router. The marker is
sampled once in the transcript. Parallel marker changes, multi-record
backlogs and processing delays remain outside the Go exercise. The live
NET-001-L trial remains NOT_RUN.

Base revision `3d2364af7b5eb5bcb0fd85cf547d68e68b026f89`. Toolchain
Go 1.26.4 darwin/arm64, Python 3.13 and Node.js 22.20.0. SHA-256 values
below refer to the first comparison unless marked otherwise.

| Item | SHA-256 |
| --- | --- |
| Procedure | `a0c8a99921764dae9857bc98d7f82c682ab5f87244389a0c5096760832869379` |
| Exercise before wording clarification | `54c8756c86d1b7f6942164cbff5eae06983a32ceb7277e4cc033c99f0aed95fb` |
| Formatted Go reader | `a5ef7426f3dc0ba4309bb4b46c4e8af79dffb4da3c3b5f9be80db6fdcb96dcd5` |
| Python driver before comment and unused import cleanup | `afdaac12c248b6e197d7b4735e020f63768ec68eaa0eb570edbcab594f71cd60` |
| Compressed public input | `4dda8b777d85527490fb5493d8db0e098cf384bcde081569da0de09c98fde117` |
| Decompressed input | `75304e87dafb27f97bf0728d2c7aaa124600babedae3341c7d23c73ee5c8ec47` |
| Repeat input, decompressed | `4f014f113ce7b581b97d65f193d63af6fe511c3c79d28476d6059b57d71fbfb1` |
| Decisions, both runs | `6e34c7daefdbcd660db12daa81f70997531fa87cbec7909ab58ca8fbba2002d2` |

After the repeat we clarified that the input contains multiple runs
and that an 80-byte lookup may miss. The source of the Go reader and the
stored decisions did not change.
