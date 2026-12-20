# BOOTSTRAP-009 · Stop the first packet after a recovered withdrawal

In four local trials, a relay discarded the first pending DATA frame
before its receiver obtained any bytes. A new packet in the same
direction was denied. An opposite-direction packet was delivered.
Four controls with the same simulated delay delivered the eight-byte
test file and returned its receipt. The experiment involved one
operator, two test registries, memory sinks and no live links.

[Procedure](plan.md) at `77bce1ef68fab38f30ea0f92c4da666c46cbb2ea`.
[Measured code](https://github.com/relcom-technologies/ipvx-research/tree/0816b54aed5a99fc469fe0058aa500e3c7ca8567/experiments/bootstrap-009)
at `0816b54aed5a99fc469fe0058aa500e3c7ca8567`. The [process observations](actions.json)
and [public replay](review.json) are separate records.

## What failed and what recovered

A witness signs [one initial state and one later change](../bootstrap-008/README.md).
Each fresh signing key has a [separate journal](journal9.py) and a local
copy. The initial votes included all four witnesses. After removing the
first local approval from each returning signer, all six retries across
two deployments reproduced their original votes. Both relays had queued
a first DATA before the harness issued any second decision.

| Withdrawal | Idle slot | Killed after journal sync | Killed after local sync | Lost both local approvals |
| --- | ---: | ---: | ---: | ---: |
| 1 to 2 | 1 | 2 | 3 | 4 |
| 2 to 1 | 4 | 1 | 2 | 3 |

The [driver](rehearse9.py) used SIGKILL on its own four disposable
children. No reply bytes were emitted. The two remaining participants
had already returned 65 bytes each before their local approval files
were removed. All six surviving identities rejected a valid conflicting
request first. Each then reproduced the authorized choice, refused
another retry when its journal was unavailable, and succeeded again
when the journal returned. The original seed and commissioning pin
survived each interruption. Private directories were discarded before
public replay.

### Local witness contract

Use absolute, canonical, disjoint paths on a trusted Unix filesystem.
`witness9.py init HOME SLOT JOURNAL` commissions one fresh key and one
new journal. Its input is empty and the result is the 32-byte public
key. The local pin binds a slot, witness key and random 32-byte token
to the journal path. The path is never supplied by a vote requester.
The journal holds the public identity, initial binding and later decision.
Its [record layout](journal9.py) binds each entry to its predecessor.
The [private copy](../bootstrap-008/store8.py) stores the signing seed.
All inputs and outputs are binary. A refusal returns exit 1, empty
stdout and `REJECT` with LF on stderr.

- `initial HOME PIN_DIGEST` takes 312 IXP3 bytes plus 1,176 enrollment
  bytes. Approve the lowercase SHA-256 of IXP3 separately.
- `withdraw HOME SOURCE FINAL_DIGEST` takes the same prefix followed by
  three or four initial votes of 65 bytes each. Approve the SHA-256 of
  the exact signed successor message for SOURCE. The [construction](assembly.md)
  defines both messages. Verify all votes before using the journal.
- Each successful vote is the slot octet and a 64-byte signature. Hold
  the journal lock, then the private lock. Require a matching local
  prefix. Sync the authorized decision to the journal first, then sync
  missing local records, then sign. Missing, inconsistent or damaged
  records cannot be replaced by reinitializing through a vote command.

The authority to select inputs is simulated. A dishonest administrator
can copy a signing key, use another signer, or rewind both stores. An
honest surviving journal in a separate directory under one account
does not establish independence across machines or administrative domains.
An interrupted write that damages the journal requires manual recovery.
The tests do not model a power cut.

## What the relay actually observed

The [path driver](relay9.py) installed a four-signature initial IXU2
update. A fresh BCP session and announcements on both links preceded
queue admission by the [existing gate](../stack-012/gate.py). Both
endpoints remained at height one. Only the relay received the new
three-signature certificate. Test time advanced four seconds in both
the control and the withdrawal trial. This is a scripted interval.

| Local observations | Paths | Held item | New input | Return direction |
| --- | ---: | --- | --- | --- |
| Unchanged state | 4 | SENT, 8 bytes each | — | RECEIPT |
| Withdrawal seen | 4 | STALE, 0 bytes each | POLICY_DENIED | NEW |

A changed head invalidates the ticket even when a permission remains
valid. The separate fresh request and [public policy replay](packet_audit9.py)
check the direction itself. The one output in each withdrawal log is
the reverse DATA. No receipt was requested for that packet. The retained
[1 to 2](evidence/paths-1.json) and [2 to 1](evidence/paths-2.json)
records include setup, both versions of the pending frame, the relay's
actual update and output frames. A public reader checks the signatures,
path, sessions, name and state proofs and ciphertext binding. Plaintext
delivery, process chronology and absence of any other output depend on
local observations.

The original paired [registry files](evidence/registry) retain three
signatures at both heights and all four first votes alongside. Only
the relay 4 update is addressed to a relay in that generated capture.
For relay 3 the driver changed the destination and slot in the unsigned
outer envelope. The signed statement is identical. Both old readers
accepted both matching histories and refused all four foreign-pin tests.

## Separate signing groups

[Comparison procedure](comparison-plan.md) and handout fixed at
`474cdb5b4c92e023a414b43f7638b4054fe9295c`. [Comparison code](https://github.com/relcom-technologies/ipvx-research/tree/a90f394cc26db2bb445f8431c03e5b0d4a6c751c/experiments/bootstrap-009)
at `a90f394cc26db2bb445f8431c03e5b0d4a6c751c`. The [Go tool](../bootstrap-007/public.go)
now also accepts `assemble-split SOURCE` and `check-split SOURCE LOCAL_SHA256`.
Only the split commands accept different subsets. The original paired
commands retain their rules. The two subsets must each contain three
or four distinct slots from the same trusted roster. The threshold
and membership do not change.

An internal agent received [assembly.md](assembly.md) as its sole
protocol input. Its first [C99 source](assemble9.c) had SHA-256
`09c8565eb6b826dbf71a7d4d70ba0f04d1938adf1cabdf35920fe77e89e4f85f`.
The original build used Apple Clang 21.0.0, libcrypto 4.1.1 and arm64.
The [first comparison](comparison.json) and a second build with
libcrypto 3.6.4 agreed on all 92 inputs. Go 1.26.4 and C produced the
same bytes for 52 histories and cleanly rejected 40 others. The 52
include all 25 mask pairs in each direction and the two recovered
decisions. Both relay envelopes from each recovered decision match the
retained logs. All 104 earlier Python and Go reads returned matching
identities. The split inspector rejected 208 incorrect pins or changed
records. This is one team's internal comparison of a single operation.

## Offline reproduction

Use Python 3.13 with [pinned packages](../../bcp/requirements.lock),
Go 1.26, pkg-config, a C99 compiler and OpenSSL 3 or later. Run here.

```sh
set -eu
out=$(mktemp -d)
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
(cd ../bootstrap-007 && go test -count=1 -race ./... && go vet ./...)
(cd ../bootstrap-007 && go build -trimpath -buildvcs=false -o "$out/founding" .)
(cd ../name-001 && go build -trimpath -buildvcs=false -o "$out/legacy" ./cmd/provision)
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic assemble9.c -o "$out/assemble9" $(pkg-config --cflags --libs libcrypto)
python3 -B -m unittest discover -s . -v
python3 -I -B verify9.py "$out/founding" "$out/legacy" "$PWD/evidence" "$PWD/actions.json" > "$out/replay.json"
cmp review.json "$out/replay.json"
python3 -I -B compare9.py "$out/founding" "$out/legacy" "$out/assemble9" > "$out/score.json"
cmp comparison.json "$out/score.json"
```

For a new local experiment with disposable test keys and process
interruptions use `python3 -I -B rehearse9.py "$out/founding" "$out/new" > "$out/actions.json"`.
Then use the same verifier with `"$out/new" "$out/actions.json"`.
Fresh keys, challenges, sessions and captures will differ.

## Exercise for an external implementer

At a clean committed revision run `python3 -I -S -B export9.py "$out/kits"`.
The two ZIPs include revision and digest inventories. At revision
`fb97adb5258f6762d0e3de9b07036a777e13d3ff` the reproduced archives were

| Recipient | Archive | SHA-256 |
| --- | --- | --- |
| Developer | bootstrap-009-inputs.zip | `f98d9695ed9a627a7db4df1a5659b1f37208b9c4f677fda26976ec0f77b1341d` |
| Reviewer | bootstrap-009-review.zip | `695c49bb5fcabe324d12cd0a412a2371d5060c900b39e17edeb48ab0da75550e` |

Send only the inputs to a participating developer. The optional
[collector](collect9.py) runs their own trusted local build. The
[reviewer](check9.py) checks only a bounded JSON submission. Preserve
the first answer before opening the reference. Authenticate the
unsigned inventories separately. Every archive includes its own
revision, so different commits produce different archive digests.

Independent onboarding, journal custody, native distribution during
a partition and the time from a real registry decision to a local
refusal remain open. No result here establishes finality or IPvX 1.0.
