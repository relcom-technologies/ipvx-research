"""Reconstruct one public BOOTSTRAP-007 transcript without any private inputs."""
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from struct import pack
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-003"))
import provision
from bootstrap import BODY, DOMAIN, Head, require
from bcp.wire import Reject
from names import RECORD
from network import (EPOCH, LABELS, PEERS, commitment, owner, prove, registry, resolve,
                     rule, snapshot, view)


SIZES = {"local.bin": (312,), "source.txt": (2,), "roster.bin": (384,),
         "enroll.bin": (1176,), "votes.bin": (387, 516), "boot.pcap": (8013, 8461)}
PCAP = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)


def files(root):
    """Read only the six named regular files in this directory."""
    directory = os.open(Path(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(set(os.listdir(directory)) == SIZES.keys(), "inventory")
        result = {}
        for name, sizes in SIZES.items():
            before = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(stat.S_ISREG(before.st_mode) and before.st_size in sizes, "type or size")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(fd)
                require(stat.S_ISREG(opened.st_mode) and os.path.samestat(opened, before), "file changed")
                data = stream.read(before.st_size+1)
            require(len(data) == before.st_size, "short or extra data")
            result[name] = data
        return result
    finally:
        os.close(directory)


def ether(slot, *, reply=False):
    device = bytes((2, 1, 0, 0, 0, slot))
    issuer = bytes((2, 1, 0, 0, 0, 5))
    return (issuer+device if reply else device+issuer)+b"\x88\xb5"


def enroll(pins, roster, raw):
    keys = [roster[i:i+32] for i in range(0, len(roster), 32)]
    require(len(set(keys)) == 12 and all(map(any, keys)), "roster keys")
    require(tuple(keys[:4]) == pins.witnesses, "witness roster")
    rows, frames, nonces = [], [], set()
    for slot in PEERS:
        pos = 294*(slot-1)
        question, answer = raw[pos:pos+83], raw[pos+83:pos+294]
        nonce = question[-32:]
        require(any(nonce) and nonce not in nonces, "challenge nonce")
        nonces.add(nonce)
        challenge = bytes([slot])+pins.profile+nonce
        require(question == ether(slot)+b"IXQ2"+challenge, "challenge")
        pair = roster[128+64*(slot-1):128+64*slot]
        require(sha256(pair).digest() == pins.devices[slot-1], "device pin")
        body = b"IXE2"+challenge+pair
        require(answer[:-64] == ether(slot, reply=True)+body, "enrollment")
        Ed25519PublicKey.from_public_bytes(pair[:32]).verify(
            answer[-64:], b"IPvX/BOOTSTRAP-002/enroll\0"+body)
        rows.append([pair[:32].hex(), pair[32:].hex()])
        frames.extend((question, answer))
    return rows, frames


def votes(raw):
    entries = {}
    for pos in range(0, len(raw), 129):
        slot = raw[pos]
        require(slot in PEERS and slot not in entries, "witness slot")
        entries[slot] = (raw[pos+1:pos+65], raw[pos+65:pos+129])
    return entries


def permissions(head, state, pins, proofs, withdrawn):
    snap = snapshot(head, state, profile=pins.profile, namespace=pins.namespace)
    current = view(snap, snap)
    current.check(pins.profile, snap.checkpoint, head.timestamp)
    found = {name.decode(): resolve(head, snap, name.decode(), proof.hex(), head.timestamp)
             for name, proof in proofs.items()}
    require(found == {"one.lab": 1, "two.lab": 2}, "name binding")
    for start, end in ((1, 2), (2, 1)):
        cid = rule(start, end)
        policy = snap.connections[cid]
        denied = withdrawn == [start, end]
        require((policy.status, policy.version) == ((2, 2) if denied else (1, 1)), "policy state")
        for transit in (3, 4):
            edges = [(rule(start, transit), 1), (rule(transit, end), 1)]
            try:
                current.authorize_path((start, transit, end), edges, epochs=(1, 1, 1),
                                       connection=(cid, policy.version),
                                       traffic=0, size=1, max_hops=2)
            except Reject as err:
                require(err.code == "POLICY_DENIED" and denied, "unexpected refusal")
            else:
                require(not denied, "withdrawal missing")
    return found


def reconstruct(pins, rows, frames, entries, source):
    mask = sum(1 << (slot-1) for slot in entries)
    # Rebuild the fixed NAME-001 leaves without accepting a root from the capture.
    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    proofs = {}
    for label in leaves:
        root, proofs[label] = prove(leaves, label, profile=pins.profile, namespace=pins.namespace)
    prior = pins.start
    identities = []
    for height, at, revoked, targets in ((1, EPOCH, None, PEERS),
                                         (2, EPOCH+4, [source, 3-source], (4, 3-source, source))):
        state = registry(rows, revoked)
        digest = commitment(state)
        body = BODY.pack(b"IXB1", pins.profile, height, at, prior, digest, pins.namespace, root)
        message = DOMAIN+body
        identity = sha256(message).digest()
        signatures = []
        for slot in sorted(entries):
            signature = entries[slot][height-1]
            Ed25519PublicKey.from_public_bytes(pins.witnesses[slot-1]).verify(signature, message)
            signatures.append(signature)
        statement = body+bytes([mask])+b"".join(signatures)
        head = Head(height, at, prior, digest, pins.namespace, root, identity)
        names = permissions(head, state, pins, proofs, revoked)
        support = b"".join(bytes.fromhex(a+b) for a, b in rows)+b"".join(proofs.values())
        for slot in targets:
            prefix = pack(">4sBBH", b"IXU2", slot, 0 if height == 1 else source, len(statement))
            frames.append(ether(slot)+prefix+statement+support)
        identities.append(identity.hex())
        prior = identity
    expected = bytearray(PCAP)
    for i, frame in enumerate(frames):
        expected += pack("<IIII", EPOCH if i < 12 else EPOCH+4, i, len(frame), len(frame))+frame
    return bytes(expected), identities, names, mask


def audit(root):
    """Check internal consistency against the supplied local trust and synthetic time."""
    try:
        data = files(root)
        require(data["source.txt"] in (b"1\n", b"2\n"), "source")
        source = int(data["source.txt"])
        pins = provision.parse(data["local.bin"])
        rows, frames = enroll(pins, data["roster.bin"], data["enroll.bin"])
        entries = votes(data["votes.bin"])
        expected, heads, names, mask = reconstruct(pins, rows, frames, entries, source)
        require(data["boot.pcap"] == expected, "capture differs from reconstructed frames")
        # Also require the unmodified BOOTSTRAP-003 receiver to accept all 15 frames.
        result = provision.replay(data["local.bin"], data["boot.pcap"], source=source,
                                  now=EPOCH+4, trusted=True)
        require(result == dict(profile=pins.profile.hex(), initial=heads[0], final=heads[1]),
                "provisioning disagreement")
    except (OSError, InvalidSignature) as exc:
        raise ValueError("invalid public file or signature") from exc
    return dict(result, source=source, destination=3-source, withdrawn=[source, 3-source],
                mask=mask, witnesses=len(entries), devices=len(rows), names=names,
                frames=len(frames), octets=sum(map(len, frames)), finality_verified=False)


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: audit7.py ABSOLUTE_PUBLIC_DIR")
    try:
        report = audit(Path(sys.argv[1]))
    except ValueError:
        sys.exit("REJECT")
    print(json.dumps(report, sort_keys=True, indent=2))
