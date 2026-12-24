# BOOTSTRAP-008 · One signer absent at the second decision

The original Go assembler and two earlier receivers accepted both
staged withdrawals. All four witnesses first signed the initial state.
Their processes exited. Three returned to sign a later state. Each
declined a conflicting choice after reopening its own directory.

[Plan](plan.md) frozen at `ae6b2da659769e6135406ef28759f4b65daffb3d`.
[Measured code](https://github.com/relcom-technologies/ipvx-research/tree/1734e1d2d03a00b81be3f9c4c243f13c2c1bcf01/experiments/bootstrap-008).
[Recorded command outcomes](actions.json) and [public replay](review.json).

| Withdrawal | Initial slots | Later slots | Refusals | Allowed after change |
| --- | --- | --- | ---: | --- |
| 1 to 2 | 1, 2, 3, 4 | 2, 3, 4 | 16 | 2 to 1 |
| 2 to 1 | 1, 2, 3, 4 | 1, 2, 3 | 16 | 1 to 2 |

The first run of the two cases used 24 distinct public keys. Per case
17 successful witness invocations include initialization, initial votes
and two identical retries of each later vote. Fifteen-frame captures
were generated locally. All 30 frames total 15,498 Ethernet bytes.
The Python and Go BOOTSTRAP-003 readers together accepted four matching
cases and refused four foreign trust sets after private store removal.
Both names resolved and the new direction checks held through both 3
and 4. No live packet was transmitted.

## Local procedure

Use Python 3.13 with [the pinned dependencies](../../bcp/requirements.lock)
on a trusted Unix filesystem and four newly created test witnesses.
Every command reads binary stdin and writes only the reply on stdout.
A rejection exits 1 with empty stdout. Each invocation is a new process.
The [harness](rehearse8.py) models the local operator choices.

1. For each slot from 1 to 4, run `python3 -I -B witness8.py init DIRECTORY SLOT`
   on empty input. Retain the directory locally. Publish its 32-byte
   Ed25519 public key. Collect device keys, derive the local 312-byte
   IXP3 file and 1,176 enrollment bytes following [BOOTSTRAP-007](../bootstrap-007/profile.md).
   Use device argument 1 for both runs. Devices never issue registry votes.
2. Approve the local roster outside the input channel. Pass its lowercase
   IXP3 SHA-256 as the last argument to `witness8.py initial DIRECTORY LOCAL_DIGEST`
   with IXP3 followed by enrollment on stdin. The witness verifies the
   device signatures, its slot and the roster, and saves the pins digest
   and height-one identity. It returns one slot byte followed by the
   64-byte signature. No direction is passed to the initial operation.
   The [message constructor](bodies8.py) computes height one alone.
3. Save all four initial votes in slot order as `SOURCE-first.bin` for
   this review. A control before slot 4 signed supplied three valid
   signatures and a valid candidate to slot 4. It was refused because
   the local initial approval was absent.
4. Separately select the direction and approve the SHA-256 of the entire
   second signed message (domain including NUL plus body, before signature).
   Derive it locally using the [fixed construction](../bootstrap-007/manual.md).
   For the three participating slots call
   `witness8.py withdraw DIRECTORY SOURCE FINAL_DIGEST`. Supply the same
   IXP3 and enrollment followed by three or four initial votes. Require
   all signatures on height one, no duplicate slots, the saved local
   binding and an exact candidate digest. Return one slot byte and one
   signature for height two only. A matching retry is allowed. A different
   decision for that directory is refused.
5. For each returning slot join its slot byte, first signature and second
   signature. Use the existing `assemble` and `check` commands. The
   original wire format still uses the **same three slots at both heights**.
   The fourth initial signature is only in the public side file. This
   exercise does not change committee membership or the threshold.

The [witness](witness8.py) uses a [locked directory](store8.py) with
exclusive file creation and synchronization before releasing a signature.
The mode-0700 directory contains mode-0600 seed, initial and decision
records in that order. Never share them. No global secret exists.
A malformed record halts use of that directory.

## Replay the retained records

From this directory use Python 3.13 and Go 1.26. The retained experiment
used the same two [Go binaries](../bootstrap-007/README.md) on macOS arm64.

```sh
set -eu
out=$(mktemp -d)
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local
(cd ../bootstrap-007 && go build -trimpath -buildvcs=false -o "$out/founding" .)
(cd ../name-001 && go build -trimpath -buildvcs=false -o "$out/legacy" ./cmd/provision)
python3 -B -m unittest discover -s . -v
python3 -I -B verify8.py "$out/founding" "$out/legacy" "$PWD/evidence" > "$out/review.json"
cmp review.json "$out/review.json"
```

[Verification](verify8.py) authenticates even the initial signer missing
from the final capture and reassembles votes in reverse order. To run a
new disposable experiment use `python3 -I -B rehearse8.py "$out/founding" "$out/new"`.
The new public files will differ. Retain the process output separately.

## Limits

One operator, one computer, synthetic time and two preplanned test outcomes.
The driver simulated unavailability by leaving one witness idle. Public
signatures cannot attest the order of local decisions. The harness knew
both possible changes and provided the digests. The SHA-256 checksums
cannot detect rollback by an owner with control over storage. An external
test still needs separate operators to authenticate the initial roster
and choose a later change independently, including failure recovery
and measurement of actual distribution to traffic participants.

[BOOTSTRAP-009](../bootstrap-009/README.md) tests loss of the local
approvals with a separately stored journal and applies a signed change
to the first queued packet in memory. It retains one administrative
domain. A simultaneous rollback of both stores remains outside the test.
