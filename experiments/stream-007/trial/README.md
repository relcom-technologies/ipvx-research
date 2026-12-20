# STREAM-007 · Two internal replays from the implementer archive

On 2026-12-19 two Codex agents received separate assignments and the
same [input archive](../../interop-001/README.md#pack-the-exercises-for-another-team).
They started without the earlier conversation, reviewer archive or
completed answers. Each used the ZIP as its only project source.
They worked in separate directories on one
computer with a common operator. This checks whether the instructions
sufficed for these tasks. It supplies no independent manufacturer result.

The original input revision was
`262cd083cf61a517d2d87b29403daf59a5161888`.
The SHA-256 of `ipvx-inputs.zip` was
`689234cf90d8f6657e70944ee67346fafdf52e5968159e23af327d50afcf469e`.
It contained 252 entries, including the checksum inventory.
The [recorded digests](first.sha256) cover the unedited programs and
their first submissions. Neither program nor submission is in that
archive. Later revisions of the kit can have different hashes.

## What each program did

- The [receiver](receive.py) read the public fixture, checked challenge
  and confirmation signatures and verified the signed packets and hops
  for both IXO3 requests and receipts. It checked the ordered commitment,
  link authentication and sealed file records. It reconstructed the
  sampled ranges and compared them with the public generator afterwards.
  Its [first answer](receive-first.json) separates advertised digests
  from digests of files it reconstructed.
- The [observer](timing.py) used only the Python standard library. It
  checked capture order and timing, renewal intervals, hop sequences,
  sample coverage and the sender's deadlines. It inferred overlap from
  offsets and lengths without reading plaintext. Its [first answer](timing-first.json)
  describes an independent calculation within this team.

## First answers compared with the recorded trials

The two submissions agreed with [the lab replay](../audit7.py) on
counts, interruption offsets, completed grant intervals, retry and
recovery times and unique and overlapping bytes in every trial.
The receiver compared the actual repeated bytes. Recovery includes
the deliberate wait, from first attempt to replacement ACK.

| Trial | BCP frames | Worker samples | Unique bytes | Repeated bytes | Recovery µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| a-40961-prefix7 | 348 | 318 | 40,961 | 8,960 | 1,005,723 |
| b-40961-prefix7 | 348 | 319 | 40,961 | 8,960 | 1,002,845 |
| a-40961-final | 390 | 277 | 40,961 | 1 | 5,012,406 |
| b-40961-final | 390 | 276 | 40,961 | 1 | 5,006,384 |
| a-1000000000-prefix7 | 880 | 262 | 33,280 | 8,960 | 1,005,280 |
| b-1000000000-prefix7 | 866 | 263 | 33,280 | 8,960 | 1,004,191 |

All four short files had SHA-256
`d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e`.
Each large file had only three observed ranges in bytes, excluding
their upper bounds. These were `[0, 10240)`, `[499988480, 500008960)`
and `[999997440, 1000000000)`. Neither submission established a
full large-file digest.

Both programs assume the fixture paths and trial structure. This
exercise omits route selection, registry validation, full HELLO and
advertisement verification, observation of process death and disk
persistence. Neither program is a general protocol validator.
It adds no score to the nine INTEROP comparisons.

## Repeat from the repository root

Use Python 3.13 with [the pinned dependencies](../../../bcp/requirements.lock)
and assertions enabled. Use only these public test fixtures. The scripts
read a ZIP and write new files. Review the JSON results even after a
successful process exit because the scripts record individual failures.

```sh
set -eu
trial="$PWD/experiments/stream-007/trial"
kit="$PWD/ipvx-inputs.zip"
work=$(mktemp -d)
(
  cd "$work"
  python3 -I -B "$trial/receive.py" "$kit" reply.json
  python3 -I -S -B "$trial/timing.py" "$kit"
  cmp reply.json "$trial/receive-first.json"
  cmp first.json "$trial/timing-first.json"
)
python3 -B -m unittest discover -s experiments/stream-007 -p test_handout.py -v
```

The [regression test](../test_handout.py) also runs without an existing
ZIP. It repacks only the eight necessary data files from the repository
into a temporary archive, checks both first responses byte for byte
and compares their fields with the original measurements. The original
authors also had the written specification and instructions in the kit.
