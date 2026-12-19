# INTEROP-006 · Implementing a port from the distributed manual

## Procedure before comparison

Use the unmodified implementation kit from revision
`e28da7bd7421c810b8dafd75c74068ba208dd0e1`. Give a new assistant
context only the extracted documents and inputs, a Node.js standard
library environment and the task of writing a reader for
[INTEROP-004](../interop-004/README.md). Withhold project sources,
comparators, other conversations, expected answers and reviewer feedback
until the first program and its results are preserved. Record missing
or ambiguous requirements. The older BOOTSTRAP examples include outcomes
and are open to the implementer. This separation is by instruction.
One operator controls the exercise. There is no independent team.

Replay all 40 histories with the 232 ordered decisions. A simulated restart
must discard transient state and use a serialized committed record.
Require exact comparison of each returned code and checkpoint identity.
Record the first program and answer digests before comparison. Preserve a
failed attempt and describe changes before repeating the comparison.

Next use fresh synthetic deployments outside the delivered inputs. Exercise
all four slots, changed trusted inputs, time boundaries, changed bytes,
valid signatures on inconsistent state, incomplete handover and conflicting
certificates. Compare against both existing readers. Count a mismatch in
any decision or exposed identity as a failure. Verify that the reader
computes its result on changed inputs. Retain the input and answer digests,
tests and limits. Do not send any traffic or require a service account.

This is a documentation usability and interoperability test for the fixed
two-name profile. It adds no new protocol identifier or conformance score.
Network delivery, hardware recovery, production admission and the IPvX 1.0
acceptance exercise remain separate.

## Additional controls after the first comparison

The original program matched all 40 published histories and the first
88 supplemental histories. Inspecting the code raised a question about
the meaning of zero in a signed timestamp. Before amending any reader,
add eight histories to that same supplemental set. On slots 1 and 2
commission at Unix second one with names valid from second one. Compare
a properly signed initial timestamp of one with a properly signed zero.
Require rejection of the latter in line with both existing readers.
On slots 3 and 4 compare T equal to the largest uint64 minus 120 with
T one second later. Require rejection on overflow. Keep the results
from the original reader on both sets.

Independently check that observing another event after a conflict leaves
the saved clock fixed. Check that invalid hexadecimal text cannot advance
the clock, reserve a certificate or cause a signed conflict. Use separate
local controls for this transport encoding outside the well-formed files.

## Instructions for a port implementer

Start with the unmodified [cases.json](cases.json) including its last LF.
Its SHA-256 is `91c26b044d7c6f746105947fa96cd418b9064765e242cba2b79b4f85e657d91e`.
Use the [INTEROP-004 input and decision order](../interop-004/README.md)
with the following extensions. No device has to run Node.js, Go or Python.

* Process IDs 1 through 96 independently in order. Reset storage only
  between histories. Return all 364 decisions. There are 356 restart
  flags. A restart can restore only a previously committed snapshot.
* Verify commissioning before event one. On failure leave the port
  unavailable and return `REJECT` with an empty head on every event.
  The signed timestamp must be positive and no later than commissioning.
  Commissioning must precede T. T + 120 must fit in a uint64.
* Use exact integers throughout. A valid time may exceed 2^53 or 2^63.
  For an installed successor, age 1,800 seconds is permitted. The end of
  a name validity interval is exclusive. Short-lived names can therefore
  prevent use before the signed statement ages out.
* Conflicting approvals remain significant even after T + 120 if a
  certificate was retained. A previously rejected state does not erase
  a valid certificate. Invalid signatures cannot cause a conflict.
* Use the original [output format](../interop-004/README.md#output-and-comparison).
  Record your first answer and its digest as a separate regression result.
  The kit includes a blank `extra-answer-template.json`.

A reviewer can compare the returned file offline using Python's standard
library. This command checks the input digest, full ordered histories,
codes and heads. It does not execute submitted code.

```sh
python3 -I -S -B experiments/interop-006/check_manual.py extra-answer.json
```

## What happened on 2026-12-19

The initial kit had 80 files and SHA-256
`d3ad93b70b8dcc05866805ab7d09abcd820867056befd125a51fe642c2085891`.
The supervisor supplied one additional rule for failed commissioning.
The original 40 cases have valid initial states throughout. The implementer
used a fresh assistant context and recorded [assumptions](notes.md).
The [first version](https://github.com/relcom-technologies/ipvx-research/tree/a62266c482263ba878d852180898f41fbf498c29/experiments/interop-006)
preserves the source, [original answer](first.json) and first 88 new histories.
Those answers matched the separate expectations for all 232 and 340 steps
respectively. The first 88-case answer SHA-256 was
`7cb02c80b661489398a4d468aa41ad394dd14f48e21e009fe1c1bf21d94c1add`.

After the [additional controls](https://github.com/relcom-technologies/ipvx-research/commit/f7e4e74df4ae4f34d63baa344ad72f997f83f6ac),
the unchanged JavaScript reader matched 94 of 96 histories.
[Its first expanded answer](expanded-first.json) exposed D1 and then D2
twice on each of cases 90 and 92. Python and Go rejected every step.
The earlier binary description specified unsigned time but omitted the
strictly positive constraint enforced by both readers. The [updated
description](../bootstrap-001/README.md#binary-test-object) now states it
explicitly. Valid timestamps of one and the last usable T still work.

Two separate adapter checks found issues outside the canonical files.

* Go returned `REJECT` after a conflict but silently raised its clock
  floor. The port now freezes its snapshot on conflict.
* With an odd number of hex digits in the successor, Python returned
  `REJECT` and could process the next good event. Go and JavaScript
  returned `WAIT_STATE` and retained a later time. Python also decoded
  upper case and spaces. All three now check canonical hex before
  committing any part of an observation. These are JSON adapter tests.

After correction the three readers matched all 364 decisions on the
expanded set and on a second set with changed keys. The published set
includes 28 failed commissions. It yields 12 INITIAL, 52 ACTIVE, 28
CONFLICT, 72 WAIT_STATE, 16 WAIT_CERTIFICATE, 16 EXPIRED and 168 REJECT.
The [revised JavaScript reader](port.mjs) returned the original 40-case
answer byte for byte. It serializes a local snapshot in memory. Python
reopens SQLite and Go simulates restarts. These results cover the fixed
test namespace, one witness change and an assumed trusted clock. They
give no evidence of crash durability for JavaScript, independent control
or a complete protocol stack.

## Reproduce from a source checkout

Use Node.js 22.20, Python 3.13 with the pinned BCP requirements and Go
1.24 or later. No public network or external signer is needed. The test
generator derives public lab keys from the literal label. Never deploy
those keys. The comparator and implementation sources stay outside the
implementation kit.

```sh
set -eu
d=$(mktemp -d)
lab=experiments/interop-006
node "$lab/port.mjs" experiments/interop-004/cases.json > "$d/initial.json"
cmp "$lab/first.json" "$d/initial.json"
node "$lab/port.mjs" "$lab/cases.json" > "$d/extra.json"
python3 -I -S -B "$lab/check_manual.py" "$d/extra.json"
python3 -I -B "$lab/challenge.py" "$d/rebuilt"
cmp "$d/rebuilt/cases.json" "$lab/cases.json"
cmp "$d/rebuilt/oracle.json" "$lab/oracle.json"
python3 -B -m unittest discover -s "$lab" -v
python3 -I -B "$lab/challenge.py" "$d/fresh" third-reader-regression
(cd experiments/name-001 && GOPROXY=off go test -count=1 -run 'TestManualPort|TestTerminalAndTextRules' .)
(cd experiments/name-001 && GOPROXY=off go test -count=1 -run '^TestManualPort$' . -args -manual-dir "$d/fresh")
```

To audit the discrepancy, run the comparator on `expanded-first.json`.
Expect exit 1 and the first difference at step one in histories 90 and 92.
The first program is available by revision in the source repository.
