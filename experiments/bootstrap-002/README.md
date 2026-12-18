# BOOTSTRAP-002 · Local cold start over Ethernet

Offline experiment extending [BOOTSTRAP-001](../bootstrap-001/README.md)
and [STACK-002](../stack-002/README.md). Four nodes use four data links
and four dedicated links to a local test issuer. All eight links are
Linux veth pairs without IP addresses in one isolated namespace.
No assigned protocol number, consensus implementation or BCP-N claim.
One supervisor controls every actor and the test witness keys.

## Trust and procedure

The operator selects a port, a slot, the deployment profile, starting
checkpoint, four test witness keys and clock locally. The supervisor
simulates physical enrollment by pinning the expected key fingerprint
through a trusted local control pipe. A peer cannot claim a different
slot or add another enrollment. Each invitation is consumed by one reply,
including a bad reply. A matching signature demonstrates control of the
signing key only. It confers no independent registration or transit right.

1. With an empty journal, exchange one challenge and one signed reply on
   each dedicated link. The actual public key pairs cross these links.
2. Issue a test checkpoint over the four admitted key pairs. Send it,
   the complete fixed-topology state and both NAME-001 proofs on each
   dedicated link. Each actor checks the signatures, state commitment,
   name proofs and its registered keys before opening BCP sessions.
3. Exercise an 8,193-byte encrypted transfer over the data links. Drop
   one receipt, stop R, require carrier loss and one duplicate over S.
   Repeat with the opposite source in a separate container.
4. Send a new signed checkpoint withdrawing the active connection on
   the three remaining issuer links. Check refusal at S and at the source.
   Keep the signed checkpoint even if accompanying state is missing, so
   the previous view cannot be reused. A complete matching update may
   supply the missing data. Conflicting signed histories stop the port.
5. Require 15 issuer-link frames and 283 data-link frames, no unexpected
   interface counter differences or drops, matching endpoint hashes,
   fresh sessions and no IP addresses or routes on fixture links. Preserve
   both captures and a report. Require the existing data capture audit.

Trusted fingerprints, test witness pins, operation scheduling, fault
injection and results still travel through control pipes. Actor state,
name proofs, admission key pairs and BCP traffic may not use those pipes
as a transport. The synthetic authority remains central to this test.
There is no external validator, real-world device authentication, proof of
independent control or measurement of partition safety.

## Fixed binary test format

Use an untagged frame, experimental 0x88B5 on an isolated dedicated pair,
with no FCS in captures. The MAC is 02:01:00:00:00 followed by the slot
byte. Slots 1, 2, 3 and 4 identify A, B, R and S. Slot 5 identifies the
issuer. Reject other addresses, types, lengths, ports or trailing data.
Integers are unsigned and big-endian.

| Payload | Fields after four ASCII bytes |
|---|---|
| IXQ2 | Slot (1), profile (32), fresh nonzero challenge (32) |
| IXE2 | Same slot, profile and challenge, Ed25519 public key (32), X25519 public key (32), signature (64) |
| IXU2 | Slot (1), withdrawal selector (1), statement size (2), signed IXB1 statement, four key pairs (256), two membership proofs (300) |

Sign ASCII `IPvX/BOOTSTRAP-002/enroll`, a zero byte and IXE2 up to but
excluding the signature. The operator pin is SHA-256 of both public keys
in wire order. Keys may not be zero or duplicated. Witness signatures
and checkpoint identity follow BOOTSTRAP-001. The statement occupies 361
or 425 bytes. Accept only the fixed topology below.
The selector is zero for no withdrawal, one for A to B, two for B to A.
Serialize the committed registry with sorted ASCII keys, lowercase key hex
and compact JSON without a final newline. The proofs are for `one.lab`
and `two.lab` in that order. Each has one nonempty sibling, a two-byte
version and presence prefix, 32-byte mask and 84-byte NAME-001 record.
The two-leaf format cannot carry general zones or arbitrary networks.

### Reconstructing the fixture without the reference code

Offsets start at the first byte after the 14-byte Ethernet header. Read
IXQ2 and IXE2 at offsets 4 (slot), 5 (profile) and 37 (challenge).
IXE2 adds the two keys at 69 and 101, then the signature at 133. In IXU2
the slot, selector, length and signed statement start at 4, 5, 6 and 8.
Read the four public pairs in ascending slot order starting at 8 plus
the statement length. At that offset plus 256 and 406 read the two
150-byte [NAME-001](../name-001/README.md) proofs.

Use SHA-256 for H. Hash the exact ASCII between backticks, without a
terminating byte, except where a separate signature domain requires it.

| Input | Value |
|---|---|
| Profile | H(`synthetic BCP deployment`) |
| Registry address | First 20 bytes of H(`synthetic native namespace`) |
| Initial predecessor at height 0 | H(`STACK-001 synthetic initial anchor`) |
| Target ID | Slot 1 for `one.lab`, slot 2 for `two.lab`, each encoded in 32 bytes |
| Owner | First 20 bytes of H(`STACK-001/test owner` followed by the target ID) |
| Node state | Active, epoch 1 |
| Fixture clock | 2000000000 at startup, 2000000004 after withdrawal, seconds UTC |

Use the following ASCII template. Replace ROWS with an array of four
arrays in slot order. Encode each pair as two quoted lowercase 64-digit
hex strings in signing then encryption order. Replace W with `null`,
`[1,2]` or `[2,1]` for selectors 0, 1 or 2. Hash the resulting bytes
with H and require equality with the state commitment in the signed body.

```text
{"allowed":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],"links":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],"registrations":ROWS,"schema":"STACK-001","withdrawn":W}
```

In the recorded test, use `test_trust.witnesses` in array order and
`bootstrap.pins` indexed by slot from the corresponding report. These
are public reproduction inputs. A live receiver must obtain its trust
inputs separately. Read one IXQ2 and IXE2 pair for each slot in order
1 through 4. Require four distinct nonzero challenges. Require the same
height-1 checkpoint on IXU2 to slots 1 through 4 with selector 0. Require
height 2 extending that checkpoint on IXU2 to slot 4, the destination,
then the source, with the source slot as selector. Require nondecreasing
signed times within 1,800 seconds behind and 5 seconds ahead of trusted
time. Both name proofs must resolve to the expected active nodes. The
Go transcript check uses the final clock for both still-valid statements.

## Recorded results

Two disposable containers ran revision
`064be6dc175466aa1e071d2a948b1904ed1d3b90`. Lengths count Ethernet
bytes from destination MAC through payload, excluding PCAP headers.

| Source | Issuer frames / bytes | Data frames / bytes | Deliveries / duplicates | Receipts |
|---|---:|---:|---:|---:|
| [A](evidence/a/report.json) | 15 / 7,749 | 283 / 304,124 | 65 / 1 | 65 |
| [B](evidence/b/report.json) | 15 / 7,749 | 283 / 304,124 | 65 / 1 | 65 |

Both transfers matched the source SHA-256. After withdrawal S returned
`POLICY_DENIED` and the sender returned `NO_AUTHORIZED_ROUTE`. The two
readers share authorship. The captures cannot establish who controlled
the devices or verify finality.

## Reproduction

Run offline unit tests with Python 3.13 and the pinned BCP dependencies.

```sh
python3 -B -m unittest discover -s experiments/bootstrap-002 -v
python3 -I -B experiments/bootstrap-002/verify_boot.py experiments/bootstrap-002/evidence/a
python3 -I -B experiments/bootstrap-002/verify_boot.py experiments/bootstrap-002/evidence/b
(cd experiments/name-001 && GOPROXY=off go test -v reader.go reader_test.go boot.go boot_test.go)
```

Python checks both captures together, including ordering, signatures and
counter totals. Go 1.24 with its standard library checks the issuer frames
and both checkpoint identities without a Python runtime. Neither reader
decrypts captured application traffic.

For the virtual-link experiment use the disposable Linux Docker image
from the [STACK-002 build](../stack-002/README.md#reproduce-locally).
Run only on an isolated local engine with a read-only container and
the explicit allowlist below. No host mounts or external networking.
From the repository root, choose A and then B, using a fresh output name.

```sh
set -eC
source_slot=A
COPYFILE_DISABLE=1 tar -cf - \
  bcp/__init__.py bcp/build.py bcp/core.py bcp/journal.py bcp/state.py bcp/wire.py \
  runners/bcp02/routes.py experiments/bootstrap-001/bootstrap.py \
  experiments/route-001/select_path.py experiments/stream-001/transfer.py \
  experiments/compact-001/compact.py experiments/name-001/names.py \
  experiments/name-001/vectors.py experiments/name-001/model.py \
  experiments/stack-001/network.py experiments/stack-001/peer.py experiments/stack-001/exercise.py \
  experiments/stack-002/links.py experiments/stack-002/actor.py \
  experiments/stack-002/ethernet.py experiments/stack-002/record.py \
  experiments/bootstrap-002/link_record.py experiments/bootstrap-002/boot_links.py \
  experiments/bootstrap-002/boot_actor.py experiments/bootstrap-002/native_lab.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
  --pids-limit 24 --memory 256m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
  -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; timeout 60 /opt/lab/bin/python -I -B experiments/bootstrap-002/native_lab.py "$1" > report.json; tar cf - report.json transfer.pcap boot.pcap' lab "$source_slot" > "native-$source_slot.tar"
```

Inspect the exit status before accepting any archive. Only the local
link fixture uses these capabilities. CI verifies stored evidence offline.
