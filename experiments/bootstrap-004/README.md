# BOOTSTRAP-004 · Planned handover of four witnesses

Can a device keep the same network identity when all four witnesses
change? This offline experiment fixes one scheduled transition on one
port. The owner supplies a separate local authorization for the change.
Both the retiring and incoming groups must sign the same transition.
The original [IXP3 file](../bootstrap-003/README.md#local-input) remains
unchanged. Its founding keys still define the network profile, even
after they have ceased to authorize new checkpoints.

This is a test of a proposed format, separate from the BCP wire protocol.
It has no network allocation, external consensus or production keys.
The time bounds and the single change below are experimental parameters.

## Inputs for equipment developers

The device already knows its slot, an authenticated 312-byte `local.bin`,
and a verified height-one state. The owner authorizes a specific new set
for that state in a 116-byte `policy.bin` delivered through the same
trusted local channel. Never take either file, the expected slot or
the clock from the peer. The exercise rechecks the old signed evidence
against that authorization. Three untrusted records may be transported
together or separately. They are the old and new IXU2 frames and one
certificate. No signing key, wallet, network lookup or Relcom service
is needed for verification.

Use unsigned big-endian integers. H means SHA-256. Concatenate fields
without separators. For K(group), hash the ASCII bytes of
`IPvX/BOOTSTRAP-004/keys`, one zero byte and the four 32-byte Ed25519
public keys in their original bitmap order. D1 and D2 identify the
respective [IXB1 bodies](../bootstrap-001/README.md#binary-test-object).
Compute each as H of ASCII `IPvX/BOOTSTRAP-001`, a zero byte and the
168-byte signed body, excluding the bitmap and signatures.

| Policy offset | Bytes | Required value |
|---:|---:|---|
| 0 | 4 | ASCII IXP4 |
| 4 | 32 | H of the entire local IXP3 file |
| 36 | 8 | Current height 1 |
| 44 | 32 | D1 selected by the owner |
| 76 | 8 | Switch time T in UTC seconds |
| 84 | 32 | K(incoming) selected by the owner |

| Certificate body offset | Bytes | Required value |
|---:|---:|---|
| 0 | 4 | ASCII IXR4 |
| 4 | 32 | Original IXP3 profile |
| 36 | 32 | Original IXP3 starting predecessor |
| 68 | 8 | Current height 1 |
| 76 | 32 | D1 |
| 108 | 4 | Retiring group epoch 0 |
| 112 | 4 | Incoming group epoch 1 |
| 116 | 32 | K(retiring) computed from IXP3 |
| 148 | 128 | Incoming public keys in bitmap order |
| 276 | 8 | T |
| 284 | 32 | D2, nonzero and distinct from D1 |

Append two signature sets after the 316-byte body, retiring first.
Each starts with a one-byte bitmap. Only bits zero through three are
allowed. At least three must be set **in each bitmap**. For each bit
in increasing order append exactly one 64-byte Ed25519 signature.
Verify every selected signature including the fourth. Sign the role's
ASCII domain, a single zero byte and the 316-byte body. The domains
are `IPvX/BOOTSTRAP-004/old` and `IPvX/BOOTSTRAP-004/new`, respectively.
Reject any extra bytes. The only possible certificate lengths are
702, 766 and 830. Two signatures from each side cannot be combined
into a quorum.

## Verification

1. Check all local input lengths and values. Derive profile, predecessor,
   registry, four witness keys and four device fingerprints from IXP3.
   Check the policy against that file. Require slot 1 through 4 and
   trusted local UTC time in the inclusive interval T through T + 120.
   Reject T equal to zero and any overflow of unsigned 64-bit time.
   In particular T must be at most 2^64 − 121. Reject an all-zero
   D1, incoming group hash or signed IXB1 time.
2. Parse [the IXU2 frames](../bootstrap-002/README.md#fixed-binary-test-format)
   as Ethernet without FCS from issuer slot 5 to the specified device.
   Require exactly 939 or 1,003 bytes per frame, selector zero, correct
   addresses, length, device roster and proofs. This exercise starts
   after enrollment and does not repeat the initial challenge.
   Use the registry and profile from IXP3 in place of fixed lab labels.
   For each slot compare H of the signing key followed by the encryption
   key to its IXP3 fingerprint. Check all eight public keys are nonzero
   and distinct. A witness key must never double as either device key.
3. Check height one under the original witnesses. Require the initial
   predecessor and D1. The signed time must be strictly before T and at
   most 120 seconds earlier. Require a valid current registry commitment
   and the two NAME-001 membership proofs for `one.lab` and `two.lab`
   pointing to slots 1 and 2, respectively.
4. Match every certificate field to the local plan and the prior state.
   The four incoming keys must be distinct, nonzero and disjoint from
   the original witnesses, device public keys and device fingerprints.
   This test excludes all overlap because IXB1 has no witness epoch.
   Require K(incoming) to match the local policy and both quorums to
   verify the change.
5. Check height two under the incoming keys only. Require D2, predecessor
   D1 and timestamp T exactly. Check all signatures and both name proofs
   again at the supplied time. Profile, registry address, registry state,
   device roster and name root must match height one. No withdrawal or
   change of rights may be combined with this handover.
6. On success return D1 and D2 together. On any failure reject the whole
   input without returning either identity. Never retry under a different
   set of keys. A verified identity alone conveys no permission to forward.

## Restart and partition exercise

The Python model in `store.py` adds a local journal. The stateless
Go and Python readers above do not write to it. Commission a new port
once before T, no earlier than the first signed time. Bind the journal
to local configuration, policy and slot. Reopen an existing file only.
Check the last trusted time on every operation and persist the highest
observed trusted time even on invalid network input. A failure to read,
validate or commit stops the operation.

| Condition | Port result |
|---|---|
| Before T | INITIAL exposes D1 only. Discard early attempts to change it. |
| At or after T, no valid certificate | WAIT_CERTIFICATE, with no identity even in a partition |
| Both quorums verified but support absent or invalid | WAIT_STATE, persist the signed target and expose neither identity |
| Verified successor by T + 120 inclusive | ACTIVE exposes D2 only after commit |
| No installation by the end of the window | EXPIRED, local recovery required |
| Two authenticated targets for the same accepted plan | CONFLICT, retain both certificates and stop across restarts |

The window bounds the first installation. After that, revalidate the
stored evidence and enforce the original signed time and name expiry
on every use. A second valid signature subset for the same target
changes no deadline. A malformed proposal cannot create a signed
conflict. A different successor frame without two groups authorizing it
does not by itself establish two authorized transitions.

The SQLite test uses full synchronous commits, a single row and a
checksum for accidental damage. Restoring an intact old database
together with an old clock can defeat this model. Hardware protection
against rollback, distribution of trusted time and local approvals,
emergency key loss, repeated rotation and live session invalidation
across a real partition remain open. No operating-system trust store
is changed.

## Examples and results

[50 public cases](examples.json) have SHA-256
`2bf1773713c0a35b6d96f2833994b4de095656370746ac991f36b5b7ffec81eb`. The file is ASCII
JSON with a final LF. Read the five lowercase hex fields `local`,
`policy`, `old`, `next` and `certificate`, and the numeric `slot`,
`now` and boolean `trusted` inputs. Compare against `code` and the
two hex fields `initial` and `final`, both empty on rejection.
These open examples contain expected results and do not count as an
independent implementation.

On 2026-12-18 UTC, an initial 48-case comparison missed a difference.
With a matching local fingerprint and valid signatures, Python accepted
a founding witness key used for device signing or encryption. Go rejected
both. Cases 49 and 50 reproduce those two configurations. Both corrected
readers accepted four cases and rejected 46. They also agreed on all
four ports of a new synthetic network. The Go CLI run under WebAssembly
matched those four results and refused a wrong slot, missing trusted
clock flag, early time and late time on each port.

Local Python tests exercised a partition, late recovery, name expiry,
a signed conflict, eight concurrent submissions, journal damage and
process exit on either side of SQLite commit. Restart before commit
retained a pending certificate. Restart after commit retained D2.
One laboratory controlled both groups. The process tests do not model
power loss or independent ownership.

## Reproduction

From the checkout root with the pinned Python dependencies and a
local Go toolchain, run offline in a fresh directory for outputs.

```sh
set -eC
out=$(mktemp -d)
export GOTOOLCHAIN=local GOPROXY=off
python3 -I -B experiments/bootstrap-004/generate.py > "$out/examples.json"
cmp "$out/examples.json" experiments/bootstrap-004/examples.json
python3 -B -m unittest discover -s experiments/bootstrap-004 -v
(cd experiments/name-001 && go test -count=1 -run '^TestRotate' ./... && go build -trimpath -o "$out/provision" ./cmd/provision)
python3 -I -B experiments/bootstrap-004/fresh.py "$out/rotation"
for n in 1 2 3 4; do
  set -- "$out/rotation/local.bin" "$out/rotation/policy.bin" "$out/rotation/old-$n.bin" "$out/rotation/next-$n.bin" "$out/rotation/certificate.bin" "$n" 2000000060 --trusted-test-clock
  python3 -I -B experiments/bootstrap-004/rotate.py "$@" > "$out/rotate-$n.python"
  "$out/provision" rotate "$@" > "$out/rotate-$n.go"
  cmp "$out/rotate-$n.python" "$out/rotate-$n.go"
  cmp "$out/rotate-1.go" "$out/rotate-$n.go"
done
```

The fresh generator writes eleven public files and discards the private
keys. Its synthetic clock is supplied by the test. The commands do not
establish trustworthy time on a real device.

### Optional WebAssembly comparison

Continue in the same shell after reviewing the Go source. The test
used Go 1.26.4 and Node.js 22.20.0. Use only a locally built module.
The host provides the public test directory and no environment variables.
Require the exact native output for all four slots and an explicit
rejection with no partial result in all sixteen negative tests.

```sh
(cd experiments/name-001 && GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$out/provision.wasm" ./cmd/provision)
for n in 1 2 3 4; do
  set -- experiments/bootstrap-004/wasi.mjs "$out/provision.wasm" "$out/rotation" "$n"
  node --no-warnings "$@" match > "$out/$n.wasm"
  cmp "$out/$n.wasm" "$out/rotate-$n.python"
  for mode in no-clock slot early late; do
    if node --no-warnings "$@" "$mode" > "$out/$n.$mode.out" 2> "$out/$n.$mode.err"; then
      exit 1
    fi
    test ! -s "$out/$n.$mode.out"
    grep -x REJECT "$out/$n.$mode.err"
  done
done
```
