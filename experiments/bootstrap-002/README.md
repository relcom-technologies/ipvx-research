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
or 425 bytes. Accept exactly the fixed topology of [network.py](../stack-001/network.py).
The selector is zero for no withdrawal, one for A to B, two for B to A.
Serialize the committed registry with sorted ASCII keys, lowercase key hex
and compact JSON without a final newline. The proofs are for `one.lab`
and `two.lab` in that order. Each has one nonempty sibling, a two-byte
version and presence prefix, 32-byte mask and 84-byte NAME-001 record.
The two-leaf format cannot carry general zones or arbitrary networks.

## Reproduction

Run offline unit tests with Python 3.13 and the pinned BCP dependencies.

```sh
python3 -B -m unittest discover -s experiments/bootstrap-002 -v
```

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
