# BOOTSTRAP-003 · Locally selected network and naming roots

An offline provisioning experiment for equipment manufacturers. The
earlier [cold-start exercise](../interop-002/README.md) fixes the
deployment profile, initial checkpoint and registry in the task.
Here the equipment owner supplies a separate binary file locally.
The peer supplies only untrusted Ethernet bytes. No program may fetch
an identifier, trust root or name from Relcom or any other service.
The file is **not** a signed invitation. Accepting a replacement from
a peer or copying the pins from its capture would defeat the test.

## Procedure recorded before comparison

Use three synthetic deployments with distinct keys. Keep the four slot
numbers, names, MAC addresses and policies of
[BOOTSTRAP-002](../bootstrap-002/README.md). Two deployments deliberately
share the same network number and registry. Their founding witness keys
must still distinguish them. Repeat cold start and withdrawal for each
source. Use empty storage and disabled network access. The only clock
input is the operator's test time. Construct the records offline. No
pcap in this directory is a measurement on a network.

For each of six histories require both Python and Go to accept the
locally selected pins and return the two exact checkpoint identities.
Try each other deployment's pins. Require rejection on cross-use,
changed local fields, a repeated witness, a spliced withdrawal,
misbound name proofs, a wrong withdrawal direction and loss of time
trust. Do not retain partial results on rejection. Regenerate all public
samples byte for byte and run the same readers against a fresh fourth
deployment without modifying their code. Retest the fixed 48 inputs.

## Local input

The file is exactly 312 octets. No padding, version negotiation or
trailing bytes. Offsets count from zero.

| Offset | Octets | Local value |
|---:|---:|---|
| 0 | 4 | ASCII `IXP3` |
| 4 | 32 | Network number chosen by its operator |
| 36 | 20 | NAME-001 registry identifier |
| 56 | 128 | Four founding Ed25519 public keys in signature bitmap order |
| 184 | 128 | Four SHA-256 device fingerprints in slot order 1 through 4 |

Reject zero fields and any repeated value among the eight 32-byte
witness and device entries. Each device fingerprint covers the public
signing key followed by the public encryption key. Each is 32 octets.
Use the following concatenations of ASCII and raw bytes. The escape
`\0` means a single zero octet. The end of each slice is exclusive.

```text
profile = SHA-256("IPvX/BOOTSTRAP-003/profile\0" || local[4:184])
start   = SHA-256("IPvX/BOOTSTRAP-003/start\0" || profile || local[184:312])
```

The network identity includes its founding witness keys. The first
predecessor also commits to the device roster for this fixed test.
Keep these as genesis inputs. This experiment provides no procedure
for future key rotation or for replacing an operator's local trust.
Treat a resolved node as a pair of profile and node number. Never reuse
a cached lookup across profiles even when names and numbers coincide.

## Ethernet input

Follow [INTEROP-002](../interop-002/README.md#inputs) with the locally
derived profile and predecessor, the local registry, witness keys and
device fingerprints in place of its original constants. The local
withdrawal direction and clock are separate inputs. Reject a capture
larger than 22,974 bytes before parsing. Check both proofs using the
local profile and registry after checking the signed commitment. Verify
all 15 frames including all copies of each state. Return the initial
and final checkpoint identities only on complete success.

Use only disposable test keys in the generator. Real provisioning must
authenticate all local values by an independent trusted channel. One
operator simulating three deployments does not satisfy the requirement
for independent networks. No real-world device identity, consensus,
live transfer or authorization is claimed.

## Public examples and results

The [separate key exercise](../bootstrap-007/README.md) uses the same
reader with new device keys and any three or four witness votes.
Its public assembler has no signing keys. The following original
examples still use one generator.

The [JSON file](examples.json) has SHA-256
`4620ff868f7aae62b508bca94cc6505aae81012e554fe7bcd326b7934bac681b`.
It is an ordered array of three examples. Decode `local` as raw hex
in the trusted part of the test harness. Derive and compare `profile`
and `start`. For each of the two `histories` use the given `source`
and `now` with clock trust enabled. Feed only the decoded `pcap` to
the untrusted input. Compare both complete lowercase hex outputs
`initial` and `final`. Treat all expected hashes as outputs only.
Never provision a real device with the published examples.

The first twelve hex digits below help identify each test. Always
compare all 32 bytes. Alpha and beta share the number and registry.
Both bind one.lab to slot 1 and two.lab to slot 2. They resolve in
separate profiles.

| Example | Profile | Start | First | Withdraw 1 → 2 | Withdraw 2 → 1 |
|---|---|---|---|---|---|
| Alpha | adbec09a1344 | b44754880732 | ce5687199c5b | 2fb684ce4cc5 | f8c97af0fc10 |
| Beta | b5e3ef588403 | 054f665b96e9 | ea40d992ad95 | be1b305508a8 | 01fc773a0976 |
| Gamma | 38193235dc03 | e717f0b2d049 | e80b4dfd7957 | e5fb47732f8a | 74fedc9d6603 |

On 2026-12-18 UTC both local readers accepted all six corresponding
histories. For each history, replacing the whole local file with either
other example failed in both readers (12 rejections per reader). They
also rejected the altered inputs in the procedure. Retesting INTEROP-002
reproduced its 48 decisions. Both command-line readers matched the
generator on a newly generated fourth deployment in both directions.
No independent implementation or operator participated.

## Reproduction with a new test network

Use a fresh directory, Python 3.13 with the BCP requirements and Go
1.24 or newer. From the project root run the following in a subshell.
The generator chooses a fresh network number, registry identifier,
four witness and four device key pairs for signing plus the four
device encryption key pairs. Only public material leaves the process.
The initial device fingerprints simulate trusted provisioning. No wallet,
account, vendor service or connection to a chain is needed.

```sh
(
  set -eC
  out=$(mktemp -d)
  python3 -B -m unittest discover -s experiments/bootstrap-003 -v
  (cd experiments/name-001 && GOPROXY=off GOTOOLCHAIN=local go test ./... &&
   GOPROXY=off GOTOOLCHAIN=local go build -trimpath -o "$out/check" ./cmd/provision)
  python3 -I -B experiments/bootstrap-003/make_lab.py "$out/network"
  for n in 1 2; do
    set -- "$out/network/local.bin" "$out/network/$n.pcap" "$n" 2000000004 --trusted-test-clock
    python3 -I -B experiments/bootstrap-003/provision.py "$@" > "$out/$n.python"
    "$out/check" "$@" > "$out/$n.go"
    cmp "$out/$n.python" "$out/$n.go"
    cat "$out/$n.go"
  done
  cat "$out/network/expected.json"
)
```

Check the output against the matching source in `expected.json`.
Both commands must fail without an accepted result if the local
file comes from another run or if clock trust is omitted. The flag
supplies a test assumption. No trusted clock is implemented here.
Two readers from the same project provide a compatibility check only.
There is no lifetime guarantee for a copied local file, no network-wide
identifier allocation and no proof of isolation after admission.
