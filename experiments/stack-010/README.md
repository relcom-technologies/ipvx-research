# STACK-010 · Network selection through delivery and withdrawal

This test carries the locally selected [BOOTSTRAP-003](../bootstrap-003/README.md)
parameters through the mixed Go and Python stack. The operator supplies
one IXP3 file per trust group over the private local setup channel. Each
device creates its own keys and returns only a fingerprint before setup.
The supervisor may provision each actor once, after receiving its fingerprint
and before any enrollment. The device checks its own slot immediately and
the entire public device roster on each verified state update. The file,
its digest and the issuer keys are never selected by a received packet.

## Plan before measurement

Use the disconnected Linux ARM64 environment, timers, pauses, fixed stream
pattern, loss, rekeying of sessions, signed checkpoint transitions and
completion limits in [STACK-009](../stack-009/README.md). Eight veth pairs,
no IP on them, no host mounts, no wallet, no external network, no more
than one CPU and 384 MiB. Actors drop capabilities before key generation.
Use fresh device and witness keys per trial, with the **same** network
number and registry across trials. Use the SHA-256 digests of the ASCII
strings `STACK-010 network` and `STACK-010 registry` (first 20 bytes for
the latter). The profile and initial predecessor come from the local file.
The Go 1.26.4 Linux ARM64 stacklab binary has SHA-256
`eb0f0127c6048bbdfc90d3aff84b4fc2953ade5dabbc8c3a9f5c182c14b1b4da`.

1. Run the split control first. Pin one founding witness set at A and B
   and another at R and S, leaving all four device key pairs, their slots,
   rights, names, number and registry identical. Each issuer signs the
   same roster and policy for its own profile. Require verified enrollment
   and initial state at all four actors. A and R run Go, B and S Python.
   Attempt a real signed HELLO in both directions on every data link.
   Require eight PROFILE_MISMATCH refusals, eight HELLOs on the taps, zero
   responses, no admitted session or data and exact interface counters.
   Verify the signatures in the sender's profile and verify rejection
   under the receiving profile. The tap order and interface counters
   identify the receiving link of each broadcast.
2. Run the six [STACK-009 assignments](../stack-009/README.md) in the
   same order with one matching IXP3 file for all four devices in each
   assignment. Check challenges, proofs, the three signed states, all
   hop signatures and the endpoint digests against those local bytes.
   Require two application pauses exceeding the five-second route lifetime,
   eight outstanding requests recovered over S within two seconds of R's
   last decision and final refusal at S and the source. Stop after the
   first unexpected failure. Preserve evidence and record any revised
   hypothesis before another attempt.
3. Recheck the six successful histories with both readers and try each
   of the other five pin sets in place of its own. Reject all 30 directed
   substitutions. Test manipulation of the report, enrollment roster and
   signatures separately. The pinned control and the successful trials
   are distinct measurements.

A single supervisor simulates local owner approval and supplies the
clock and test witnesses. Signed endpoint statements bind the profile
through the checkpoint digest. The bundled local files allow reproduction
of the experiment only. Separate owners must authenticate their own local
settings. There is no independent operation, production trust root,
witness rotation, native chain finality or new protocol assignment here.

## Equipment exercise

Use only the public files in the implementation input archive. Treat the
four IXP3 files as synthetic local choices for this exercise. They contain
no secrets. A production device must obtain its configuration separately.
For each directory, parse `boot.pcap` and `transfer.pcap` as classic
Ethernet PCAP with the header and per-record rules in
[INTEROP-002](../interop-002/README.md). Replace its 15-frame scenario
and size bound with the counts here. Allow at most 28,000 bytes for the
issuer capture and 460,000 bytes for the short data capture. Reject any
trailing bytes. Test in isolation and record the results separately from
the scored examples.

1. In [split](split/) provision A and B from `local.bin`, R and S from
   `relays.bin`. In [the A transfer](evidence/a-r-carrier-8193/) and
   [the B transfer](evidence/b-s-silent-8193/) provision all slots using
   that directory's `local.bin`. Derive the profile and predecessor using
   BOOTSTRAP-003. Use its registry address, witnesses and fingerprints.
   The issuer format and registry template come from
   [BOOTSTRAP-002](../bootstrap-002/README.md#fixed-binary-test-format).
   Replace its hard-coded profile, registry, predecessor and test clock.
2. Follow the slot order A, B, R, S (1 through 4). Verify one IXQ2 and
   its IXE2 reply per slot, then four IXU2 updates at height one with
   selector zero in the same order. Check every signed view, key pair,
   commitment and both name proofs. All four devices appear in each
   view. Require equal checkpoint identities per height **within each
   trust group**. First signed time is 2000000000 UTC seconds. Use that
   as the trusted test time for split and 2000000060 for the two transfers.
3. Split ends after those 12 issuer frames. Verify eight broadcast HELLOs
   under the sending profiles in tap order 1→3, 3→1, 3→2, 2→3, 2→4,
   4→2, 4→1, 1→4. Target slots come from the link schedule. The broadcast
   address itself does not identify a target. Check that the receiving
   profiles reject all eight and there are no other frames.
4. In each transfer, verify the next three IXU2 updates at height two
   (destination, source, S with selector zero) and the last three at
   height three (S, destination, source with selector equal to source).
   Require 18 issuer frames. Verify the predecessor chain and both names
   at every step. R receives only height one.
5. For data links encode a slot as 32 unsigned big-endian bytes for IDs
   and as five big-endian bytes after 02 for MACs. H is SHA-256. Owner is
   the first 20 bytes of H(ASCII `STACK-001/test owner` followed by ID).
   Each directed edge and connection ID is H(ASCII `STACK-001/rule`,
   source ID, destination ID concatenated without separators). Node
   status and epoch are 1. Roles are 1 on endpoints and 2 on relays.
   Both directions of each edge have version and status 1. Each edge
   costs 1 via R and 2 via S. Masks are 7 and size limits 1500. Permit
   both two-hop paths per connection. Its version and status change
   from 1 to 2 only in the withdrawn direction.
6. Verify 343 transfer frames per directory. Check signatures, checkpoints,
   sequences and retry identities in each direction. Compare directed
   queues separately within the phases in [STACK-007](../stack-007/README.md)
   and STACK-009. The A transfer runs from 1 to 2 with stream ID
   `e3a2e25be8fd0d4e571ee7328224da93`. The B transfer runs from 2 to 1
   with `fb22eeb03a6f52236b95ec62720b7898`. Reconstruct the expected
   [stream records](../stream-001/README.md) using 8,193 bytes, byte i
   equal to i modulo 251 starting at zero, in 128-byte chunks. Check
   the message IDs and request hashes against the visible fields.
   The sender retries zero-based chunks 32 through 39 via S. The
   last DATA to S is a held probe for ASCII `revocation check` sent
   before withdrawal. There is no onward frame.

The input archive omits private keys, reports and reference programs.
It allows comparison of public commitments and signatures. It cannot
decrypt payloads, establish local refusal reasons or reproduce the
actors' clocks. In the full lab, signed start and completion statements
are additional evidence for the object digest. Local timers, interface
counters and refusal logs are observations by the same operator.

## Measurements on 2026-12-18 UTC

Source and plan at `7e98d8b8010a337e033b3986c22f886f647585c5`.
An initial Go test selection included the replay before the captures
existed and failed on missing input. The test passed with the captures.
The split control ran first. All eight receiving decisions were
PROFILE_MISMATCH. There was no response, session or application frame.
The six runs below followed without a repeated live trial.

Each label gives the sender, Go relay, fault and object size. Rounds
count renewals before and after the signed refresh. Gaps are measured
between consecutive DATA attempts at the tap. Lateness is the maximum
time between a scheduled renewal and acceptance of all its responses.
Recovery runs from R's last decision to confirmation of all eight
requests, and completion runs from activation to the last confirmation.

| Trial | Rounds | Data-link frames | Gaps (s) | Late (ms) | Recovery (s) | Completion (s) |
|---|---:|---:|---:|---:|---:|---:|
| a-r-carrier-8193 | 3/3 | 343 | 5.405442 / 5.405119 | 12 | 1.034320 | 11.967464 |
| b-s-silent-8193 | 3/3 | 343 | 5.406610 / 5.402933 | 10 | 1.019044 | 11.969815 |
| a-s-silent-8193 | 3/3 | 343 | 5.403277 / 5.407345 | 10 | 1.030957 | 11.944209 |
| b-r-carrier-8193 | 3/3 | 343 | 5.403397 / 5.405836 | 11 | 1.019265 | 11.932577 |
| a-r-carrier-1000000 | 7/9 | 31391 | 5.413680 / 5.406572 | 62 | 1.028475 | 26.684661 |
| b-s-silent-1000000 | 9/7 | 31399 | 5.413404 / 5.406188 | 65 | 1.023648 | 27.138832 |

Python and Go checked the split control and all six matching histories, including the two
large captures. Each rejected the other five configurations for each
history, 30 substitutions per reader. Across the six transfers there
were 64,162 data-link and 108 issuer frames. In each run the receiver
suppressed four duplicates. S and the sender refused after withdrawal.
All keys and measurements come from one laboratory.

## Offline review

From the repository root, use Python with the pinned BCP dependencies
and Go with the local toolchain. The repository includes the complete
split control and four short transfers. For each long transfer it holds
the configuration, issuer capture, signed endpoint statements and
report with the data capture hash. Default tests check this smaller
set. They cannot check the long data frames in its absence.

```sh
set -eu
python3 -I -B experiments/stack-010/verify_split.py experiments/stack-010/split
python3 -B -m unittest discover -s experiments/stack-010 -v
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernet(Local|Split)' -count=1 -v ./...)
```

For the full review, export IPVX_LOCAL_CAPTURES as the absolute path
to the separate STACK-010 archive's unpacked evidence directory. Check
its inventory and these committed files first.

```sh
set -eu
: "${IPVX_LOCAL_CAPTURES:?absolute path to the unpacked evidence directory}"
for trial in a-r-carrier-1000000 b-s-silent-1000000; do
  for f in local.bin boot.pcap report.json; do
    cmp "experiments/stack-010/evidence/$trial/$f" "$IPVX_LOCAL_CAPTURES/$trial/$f"
  done
  python3 -I -B experiments/stack-010/verify_local.py "$IPVX_LOCAL_CAPTURES/$trial"
done
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernetLocalReplay$' -count=1 -v ./...)
```

## Repeating an isolated trial

Use Bash in a disposable Linux ARM64 lab with Go 1.26.4. The image
build needs package downloads. Review the capture script and container
limits before running. The example runs the split control. Check its
extracted archive before continuing with each row label in table order.
Give every trial its own extraction directory named for the trial.
Preserve partial archives on failure. Keys, clocks and signatures vary.

```bash
set -euo pipefail
set -C
out=$(mktemp -d)
build=$(mktemp -d)
source_tree=$(mktemp -d)
git archive 7e98d8b8010a337e033b3986c22f886f647585c5 | tar xf - -C "$source_tree"
cd "$source_tree"
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags stacklab -o "$build/stacklab" .
)
printf '%s  %s\n' eb0f0127c6048bbdfc90d3aff84b4fc2953ade5dabbc8c3a9f5c182c14b1b4da "$build/stacklab" | shasum -a 256 -c -
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$build"
cat experiments/stack-002/ethernet.Dockerfile > "$build/Dockerfile"
printf '\nCOPY --chmod=0555 stacklab /usr/local/bin/stacklab\n' >> "$build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$build")
bash experiments/stack-010/capture.sh "$image" "$out" split
mkdir "$out/split"
tar xf "$out/split.tar" -C "$out/split"
python3 -I -B experiments/stack-010/verify_split.py "$out/split"
```
