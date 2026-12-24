# INTEROP-001, offline comparison kit

This is a proposed engineering check for [independent implementations](../../docs/ipvx-roadmap.md).
It does not certify a product or confer rights. The repository's
[implementation and redistribution terms](../../README.md#content-and-dependency-rights)
remain an open issue. No network, vendor account or private credentials are
needed to export inputs or compare results. The comparator uses only Python
3.13's standard library. The test corpus is public and is not a blind test.

## Produce inputs

### Pack the exercises for another team

From a clean Git checkout at the intended commit, run this from the
repository root. The exporter uses Git and Python 3.13's standard library.
Choose a new output file. No dependencies or network access are required.

```sh
python3 -I -S -B experiments/interop-001/export_inputs.py ipvx-inputs.zip
```

The command prints the archive SHA-256. Its output includes English
and Russian starting instructions, an evidence form, specifications,
the 91-case request, [48 cold-start cases](../interop-002/README.md),
[96 link cases](../interop-003/README.md),
[40 port histories](../interop-004/README.md),
[24 recovery histories](../interop-005/README.md),
[96 supplementary port histories](../interop-006/README.md),
[198 transit histories](../interop-007/relay.md),
[32 file receiver histories](../interop-008/client.md) and
[50 file sender histories](../interop-009/sender.md). The nine comparisons
cover 675 cases. Each has a separate blank answer template. Files
are selected explicitly from the Git commit. The generated BCP and NAME
request and the committed inputs must match their pinned digests.
Stored ZIP entries have fixed order, metadata and timestamps.

The input ZIP contains 262 files plus the unsigned inventory `SHA256SUMS.txt`.
It includes four captures and a summary for the unscored
[INTEROP-008 frame replay](../interop-008/ports/replay.md). Reconstruct
two distinct files of 40,961 bytes from 1,204 complete Ethernet frames.
Check both loss cases in each direction and keep the observations
separate from the nine comparisons. The trace alone cannot establish
storage on the receiving device.

The unscored [Linux Ethernet replay](../interop-008/ports/ethernet.md)
adds four captures of the same scenarios on virtual links. Use the
second series' own labels and summaries. Reconstruct the traffic on
each of the 104 interfaces per trial, then compare the packet and byte
counts with the recorded Linux counters. Check unused links, drops and
loopback traffic separately. The offline exercise requires no Linux host.

In the third unscored [replay](../interop-008/ports/outage.md), one
group in each of four captures ends at relay 7. Identify the last frame
to reach that relay, check its SHA-256 against the intervention report
and follow the retry on the alternate path. Reconcile all 1,190 frames
with the Linux counters. Only the supervisor reports the process exit.

For the fourth unscored [replay](../interop-008/ports/clock.md), check
the sender's retry deadlines against the times recorded by an observer.
Use the four captures and reports in `ports/clock/`. Match each frame
to its batch and check when the alternate grant changed. The records
let you check timing consistency within one lab. They cannot establish
which process made the decision to retry.

For the optional [IXO3 byte check](../stream-006/opening.md), validate
the [public opening pair](../stream-006/example.json) and its two receipts.
Record the common manifest and rejection of mismatched inputs separately
from the nine scored comparisons.

The [STREAM-007 exercise](../stream-007/replay.md) connects that opening
to an interrupted transfer in each direction. Give the implementer only
the public inputs and retain the first submission before comparison.
Ask which payload bytes can be recovered from each capture and how
the alternate path resumes the transfer. Record the six answers separately.
The nine scored comparisons are unchanged.

The [paired clock exercise](../stream-012/replay.md) gives the implementer
six captures and [timelines](../stream-012/evidence/inputs.json) without
the endpoints' reported decisions. Reconstruct the two deadline checks
and separate the observer's input delay from the actual retry. Keep the
first submission separate from the scored comparisons.

The optional [STREAM-013 exercise](../stream-013/plan.md) asks the
implementer to choose a primary and a backup for IXO3 from local route
offers. Use the [56 inputs](../stream-013/cases.json) offline. Save
each exit status and exact output before comparison. Distinguish an
invalid input from a valid set with no suitable pair. This exercise
adds no score and cannot establish that the peer has a return route.

For the unscored [ROUTE-005](../route-005/README.md) exercise the kit
supplies three independent resets. For each reset it includes the
public roster, a capture and the transmission and reception times.
Reconstruct routing from signed frames and record the first predictions
before consulting the full worker reports. Captures alone cannot prove
local refusals, successful decryption or independent operation.

For a separate [ROUTE-006 exercise](../route-006/README.md#reproduce-offline)
with no observed DATA or completed answers, give the implementer only the
generated `exercise.zip`. Record the first submission before consulting
the reviewer. The task covers staggered starts and fresh sessions after
router replacement.

The separate [ROUTE-007 exercise](../route-007/README.md#reproduce-offline)
uses five further captures. Derive which neighbour initiated each
replacement, locate crossed HELLOs and old-session rejections, and
predict 40 route choices. Give only its `exercise.zip` to the participant.
Keep the two exercises and their matching reviewers in separate directories.

The [ROUTE-008 exercise](../route-008/README.md#reproduce-offline)
includes the digests of control frames deliberately omitted after
Ethernet capture. Decide when each reconnected link became usable.
Use only its `exercise.zip` to predict 40 route choices and five link
summaries. The reviewer checks the recorded submission separately.

Keep the reference source, comparison tools and answers with the reviewer.
The exercises are open book. Some historical explanations mention
specific expected results. Independent authorship must be documented
separately. This package grants no additional licence.

### Pack the offline comparisons for the reviewer

At the same Git commit, run this from the repository root with a new filename.

```sh
python3 -I -S -B experiments/interop-001/export_reviewer.py ipvx-reviewer.zip
```

The [reviewer exporter](export_reviewer.py) prints the reviewer ZIP SHA-256.
The archive contains 31 files plus `SHA256SUMS.txt`.
Keep this archive separate because it contains expected answers. After
recording first submissions, open `START.md` in the reviewer archive for
English and Russian instructions. Check the exact input ZIP SHA-256 and
revision against `review.json`. The nine comparisons run independently
with Python 3.13's standard library, without Git or network access.
ROUTE exercises have separate review procedures.

For a separate local release check, use the [STREAM-018 input and
review kits](../stream-018/README.md#external-exercise). The 151 clock
histories have their own results and leave these nine comparisons intact.

### Export only the 91 cases

From this directory use new local file names. The tools refuse to overwrite
existing output files.

```sh
python3 -B kit.py export request.json
python3 -B kit.py check answer.json
```

The first command prints the SHA-256 of the exact request file including
its final newline. The current 91-case digest is
`7351416cbe3f51c0f36666bce226d1966cad84b8807c7918658d0c7744d3d997`.
Process the cases with your own implementation and write the response before
running the second command. Never use public fixture keys in a real network.
No implementation code runs inside the comparator.

The [Go reader](goreceiver/README.md) accepts exactly this request on
standard input, including its final newline. Its answer goes to standard
output. Keep the answer separate until the comparison step.

## Inputs

- The request is an ASCII JSON object, schema 1. Binary fields are lowercase
  hexadecimal without a prefix. IDs are decimal integers in file order.
  Each case is isolated. Restore initial state before each case.
- Cases 1–51 are [BCP 0.2](../../docs/proposals/bcp-0.2/README.md).
  The full Ethernet frame is `ethernet`. Use the supplied receiver NFT,
  public keys, link addresses, pending handshake state and checkpoint
  assumptions. See [byte layouts](../../docs/proposals/bcp-0.2/wire-format.json)
  and [implementation notes](../../docs/proposals/bcp-0.2-implementation-notes.md).
  Use the original N29 and the repaired hop envelope as distinct cases.
  The former fails link authentication before payload validation.
- For BCP initialize both directions of the supplied sessions, sequence
  floors from `last_link_sequence` or zero, monotonic time 100 s and session
  lifetime at most 300 s. Remember `pending_hello` at this instant. NFT 3
  has also sent `pending_challenge`. Seed the requester outbox. Apply
  `previous_receipt_phase` when present. Seed the destination's prior
  request hash for `stored_request_hash_hex`. Each case's assumptions
  override the fixture clock and finality flags. Apply node, edge and
  connection overrides to latest state L only. The optional
  `checkpoint_override` selects C. L defaults to C unless explicitly set.
  These synthetic attestations test behavior after state verification.
- Cases 52–91 use the [NAME-001 rules](../name-001/README.md).
  `profile`, `registry`, `root`, `header`, `trusted`, `now` and `node`
  are local inputs. `name` and `proof` are untrusted bytes.

## Outputs

Write a JSON object with exactly two fields. `request_sha256` contains the
digest of the original request file. `answers` contains one object per
case in order. Never omit failures. Additional fields fail comparison.

| Kind | Exact answer fields | Contents |
|---|---|---|
| BCP | id, code, action | ACCEPT and the appropriate action, or rejection code and LOCAL_REJECT_NO_APPLICATION_EXECUTION |
| NAME | id, code, record | FOUND with the 84-byte record in hex, or failure code with the empty string |

The successful BCP action labels are PENDING_CHALLENGE, CONFIRM_SESSION,
ADMIT_SESSION, CACHE_ROUTE, FORWARD and DELIVER. Use the role of the
receiver to distinguish forwarding and delivery. The comparator reports
mismatched IDs and exits nonzero for any missing, malformed or different
answer. A complete match says nothing about code independence or real links.

## Reference self-check

With [the core dependencies](../../bcp/requirements.lock) installed, use

```sh
python3 -B reference.py local-answer.json
python3 -B kit.py check local-answer.json
```

The reference self-check uses repository fixtures. The 91 local answers
matched on 2026-12-18. For an external exercise record the implementation
repository and revision, authorship, platform, input digest, output file,
discrepancies and which operators administered each device. Public evidence
must exclude personal data, credentials and private network details.

## What still needs independent evidence

| Check | Local evidence | External evidence needed |
|---|---|---|
| Parser, state and names | 91 input decisions and [C99 capture checks](../wire-001/README.md) | Independent reader output with revision and test conditions |
| Node and router roles | [Two paths](../route-001/README.md) and [12 Go/Python exchanges](goreceiver/README.md#measured-exchange) over pipes | Swap independent implementations on two live links |
| Recovery | [Encrypted transfer](../stack-001/README.md) after one relay exits | Restart, reroute and equal file hashes across three operators |
| Native startup | [Bootstrap model](../bootstrap-001/README.md) | Verified consensus transport without IP, DNS, NTP or vendor service |
| Revocation | [EVM and partial LC observations](../bcp02-net-001-l/README.md) | Finalized updates tied to captures and refusal times |
