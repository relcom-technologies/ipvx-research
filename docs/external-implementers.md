# IPvX for an outside implementation team

Start here if you want to write your own IPvX implementation. This page lists
the exercises that exist, how to build them and what the documents do not yet
tell you. State of `main` at [16cc56ae](https://github.com/relcom-technologies/ipvx-research/tree/16cc56aef1413da2d3b9986f225febcc0c9010f6), 25 December 2026.

Everything here is experimental. No licence to implement or redistribute has
been granted, see the [rights statement](../README.md#content-and-dependency-rights).
Passing an exercise gives no certificate and no access to any network. No
outside team has taken part so far. Every earlier trial of these exercises
was run by assistants of this project.

## Where to begin

1. Build or receive `ipvx-inputs.zip`. Open `START.md` in it (Russian:
   `start-ru.md`).
2. Begin with INTEROP-001, 91 cases. It needs no network, account or wallet.
3. Save your first answers and their SHA-256 before you see any results.
   A wrong first answer is useful, please keep it.
4. Fill in `evidence.md`: who wrote the code, what you read, what was unclear.
5. Send only the JSON answers and that form. We compare data and do not run
   your code.

The repository is public, so its code and expected answers are one click
away. If your team consults them, note what and when. The result then shows
portability and no longer an implementation from the documents alone.

## The exercises

Run the commands from the repository root of a clean checkout with Python 3.13.
Each writes one archive for the implementer and a separate one with the
expected answers for the reviewer. `$out` is a new, empty directory.

| Exercise | What you build | Command |
| --- | --- | --- |
| [INTEROP-001 to 009](../experiments/interop-001/README.md#pack-the-exercises-for-another-team) | Frame, name, startup, link, relay, file receiver and file sender logic: 675 cases in nine comparisons | `python3 -I -S -B experiments/interop-001/export_inputs.py "$out/ipvx-inputs.zip"` and `export_reviewer.py "$out/ipvx-reviewer.zip"` |
| [STREAM-007](../experiments/stream-007/replay.md) | Reconstruction of six interrupted transfers | Included in `ipvx-inputs.zip` |
| [ROUTE-006](../experiments/route-006/exercise.md), [007](../experiments/route-007/exercise.md), [008](../experiments/route-008/exercise.md) | Route choice after routers restart or a handshake frame is lost | `python3 -I -B experiments/route-006/handoff.py "$out/route-006"`, same for 007 and 008 |
| [BOOTSTRAP-007](../experiments/bootstrap-007/README.md#three-offline-kits), [009](../experiments/bootstrap-009/README.md#exercise-for-an-external-implementer), [010](../experiments/bootstrap-010/README.md#portable-exercise-for-implementers), [012](../experiments/bootstrap-012/README.md#exercise-for-an-implementer) | Your own test registry, signing by witnesses, a relay that misses updates | `python3 -I -S -B experiments/bootstrap-007/export7.py "$out/b007"`, then `export9.py`, `export10.py`, `export12.py` in their folders |
| [BOOTSTRAP-013](../experiments/bootstrap-013/README.md#manufacturer-exercise) | Signed time | Needs Go; commands in its README |
| [BOOTSTRAP-014](../experiments/bootstrap-014/README.md#manufacturer-exercise), [015](../experiments/bootstrap-015/README.md#exercise-for-a-manufacturer), [016](../experiments/bootstrap-016/README.md#exercise-for-a-manufacturer) | State notice, request for missing state, relay key change | `python3 -I -B experiments/bootstrap-014/kit14.py "$out/b014"`, then `kit15.py`, `kit16.py` in their folders |
| [STREAM-018](../experiments/stream-018/README.md#external-exercise) | Releasing a queued packet under a local clock | `python3 -I -S -B experiments/stream-018/export18.py "$out/s018-inputs.zip" "$out/s018-review.zip"` |
| [STREAM-019](../experiments/stream-019/README.md#offline-kits) | Nothing new: it reproduces project code on your machine | `python3 -I -S -B experiments/stream-019/export19.py "$out/s019"` |

The ROUTE exercises and BOOTSTRAP-013 to 016 also need the
[pinned Python packages](../bcp/requirements.lock). The BOOTSTRAP-007 operator
archive contains a solution, so open it only after your own first answer.

Two more sets exist in draft pull requests and are not in `main`: a reader for
the local registry state, 562 queries
([PR 101](https://github.com/relcom-technologies/ipvx-research/pull/101),
`data/reader-exercise/`), and session selection on a link, ROUTE-009
([PR 93](https://github.com/relcom-technologies/ipvx-research/pull/93)).

### Build check on 25 December 2026

Clean clone of the revision above, macOS, Python 3.13.1, Go 1.26.4. Every set
in the table was built twice. All archives came out byte for byte identical.

| Check | Result |
| --- | --- |
| `ipvx-inputs.zip` | 262 files and an inventory, no hash mismatch, SHA-256 `3ccc1ec1c480ae5a82f7b16cacbb7395c5ec7cecdee35b90b6656674a439b17f` |
| `ipvx-reviewer.zip` | 31 files and an inventory, no hash mismatch, bound to the input archive, SHA-256 `04df7ee99756d1ef5b5f0d664cbb6a36621c4b9984b1273fb361f24092af4dac` |
| Export tests `test_kit`, `test_reviewer`, `test_inputs` | 10 of 10 passed |
| ROUTE-006, 007, 008 | `exercise.zip` matches the SHA-256 in each README |
| BOOTSTRAP-013 to 016 | Match the published `kit.json` |
| Other sets | Built, inventories match |

Archives that name their source revision change with every commit. Compare your
digest with one built from the same commit.

### Trial from the archive alone

On the same day another assistant of this project, given only the unpacked
input archive, wrote a reader for the 91 cases of INTEROP-001. Its first answer
matched **88 of 91**. It had marked all three misses (10, 11 and 23)
beforehand as places where the documents give no rule: which error to report
for a wrong ciphertext hash, for ciphertext that does not decrypt, and for a
block hash that differs between the two Ethereum clients. Four more state cases
matched by guess. The [record](../experiments/interop-001/kit-trial/README.md)
keeps its code, answer, notes and a view of which topics a whole node lacks. This tests the documents. It is not an
outside implementation.

## What the documents leave open

The exercises cover separate parts. A complete node that can talk to someone
else's cannot be built from the documents alone today.

The row numbers refer to the [map of remaining work](ipvx-1.0-remaining-work.md).
D1 to D7 are the owner's decisions listed there.

| # | What is missing | Where it shows | What closes it | Who |
| --- | --- | --- | --- | --- |
| 1 | One specification. The binding text is spread over a profile, implementation notes, experiment descriptions and twelve Internet-Drafts, and nothing says which wins | The archive contains none of the drafts. The [drafts](../rfcs.html#internet-draft) in turn point to files of this repository | One version with a list of what is mandatory (1.0-3) | Owner chooses (D2, D4), agent writes |
| 2 | An English text of the binding BCP 0.2 rules | The [profile](proposals/bcp-0.2/README.md) and its [predecessor](proposals/bcp-minimal-0.1.md) are in Russian only | A translation, or an English normative text (D4) | Agent, after D4 |
| 3 | A table from condition to error code | `FINALITY_REQUIRED` appears only as a [number in a list](proposals/bcp-0.2/wire-format.json). Codes for a packet from the future and for most handshake faults are not stated | A table with one line per condition | Agent |
| 4 | One order of checks | The [wire format](proposals/bcp-0.2/wire-format.json) lists framing checks in two different orders | The same table | Agent; the owner if the pinned profile must change |
| 5 | Registry details in the archive: contracts, addresses and code hashes, storage layout, how records are created | [Contracts](../contracts/bcp02/README.md) are linked but not packed. Without the code hashes a team cannot compute the profile identifier of a deployment | Add them and the light-client profile to the archive | Agent |
| 6 | Startup against a real registry | Two designs exist: the [bootstrap draft](../rfc/draft-shkittin-ipvx-bootstrap-03.html) with Ethereum proofs, which stops at the Electra version, and the [witness signatures](../experiments/bootstrap-001/README.md) of the lab experiments | A choice (D3) and one format with test data | Owner, agent |
| 7 | Checks before the first packet | The [identity](../rfc/draft-shkittin-ipvx-identity-registry-02.html) and bootstrap drafts want traffic class, size and cost checked first. The [reference core](../bcp/state.py) checks class and size later and has no cost limit there | One rule, then a test | Owner for the profile, agent |
| 8 | Choice between equal routes | The profile and the [core](../bcp/core.py) compare three values, [ROUTE-001](../experiments/route-001/README.md) five | One rule in the specification | Agent; the owner for the profile |
| 9 | Retry times | The strict profile waits 5 s, [STREAM-001](../experiments/stream-001/README.md) 1, 2 and 4 s | State which applies to what (D2) | Agent |
| 10 | Large transfers | The [transport draft](../rfc/draft-shkittin-ipvx-transport-01.html) describes the small-chunk format. The billion-byte runs used [other formats](../experiments/stream-002/README.md) | Specify the chosen one (D2), with congestion control and an application interface (0.7-1, 0.7-3) | Owner, agent |
| 11 | Compact records | In no draft. [COMPACT-001](../experiments/compact-001/README.md) and [003](../experiments/compact-003/README.md) differ on whether ERROR frames may start a context | Decide whether 1.0 has them (D2) | Owner, agent |
| 12 | Names: where the naming root comes from and who may write | [NAME-001](../experiments/name-001/README.md) calls both open | A naming registry (0.4-2) | Agent, after D3 |
| 13 | Reserved numbers and version upgrades | `IXR4` marks two different records, in [BOOTSTRAP-004](../experiments/bootstrap-004/README.md) and [STREAM-004](../experiments/stream-004/README.md). EtherType 0x88B5 is reserved for local experiments | An allocation table and rules for new versions (D5) | Owner, agent |
| 14 | Broken references in the archive | 242 linked files are not packed. Omitting code and answers is deliberate, but the rights statement, the drafts, ROUTE-006 to 008 and BOOTSTRAP-007 to 016 are missing too | Pack them or link to the web | Agent |
| 15 | Licence, security contact, conformance policy | None exists ([rights statement](../README.md#content-and-dependency-rights)) | D1 and D5 | Owner |
| 16 | Session and relay behaviour: who starts, crossed HELLOs, replacing a live session, when to send ERROR, what a relay keeps over a restart | The [coverage table](../experiments/interop-001/kit-trial/coverage.md), topics 2, 5 and 6. [ROUTE-006 to 008](../experiments/route-008/README.md) tested parts of it but are not in the archive | One state machine in the specification (1.0-3) | Agent |

The case descriptions and notes reveal the expected result of cases 29 and 30,
so a match there says little.
