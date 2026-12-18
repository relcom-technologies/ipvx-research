"""Generate disposable synthetic transcripts. Never use these keys on a network."""
from pathlib import Path
import secrets
from struct import pack
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from provision import parse
from kit import encode
from link_record import QUESTION, wrap, respond, encode as update
from network import EPOCH, PEERS, digest, issue, registry


def sample(seed, network, namespace):
    def derive(role, slot):
        return digest(b"IPvX/BOOTSTRAP-003/test\0"+seed+role+bytes([slot]))

    witnesses = [Ed25519PrivateKey.from_private_bytes(derive(b"w", n)) for n in PEERS]
    signing = [Ed25519PrivateKey.from_private_bytes(derive(b"s", n)) for n in PEERS]
    encryption = [X25519PrivateKey.from_private_bytes(derive(b"e", n)) for n in PEERS]
    public = lambda k: k.public_key().public_bytes_raw()
    rows = [[public(a).hex(), public(b).hex()] for a,b in zip(signing, encryption, strict=True)]
    devices = [digest(bytes.fromhex(a+b)) for a,b in rows]
    local = b"IXP3"+network+namespace+b"".join(map(public, witnesses))+b"".join(devices)
    pins = parse(local)
    profile = pins.profile
    result = dict(local=local.hex(), profile=profile.hex(), start=pins.start.hex(), histories=[])
    for source in (1, 2):
        frames = []
        for n in PEERS:
            nonce = derive(b"q"+bytes([source]), n)
            request = wrap(n, QUESTION.pack(b"IXQ2", n, profile, nonce))
            reply = respond(n, request, rows[n-1], signing[n-1], expected_profile=profile)
            frames.extend((request, reply))
        initial, first = issue(witnesses, registry(rows), 1, EPOCH, pins.start,
                               profile=profile, namespace=namespace)
        final, last = issue(witnesses, registry(rows, [source, 3-source]), 2, EPOCH+4,
                            first, profile=profile, namespace=namespace)
        frames.extend(update(n, initial) for n in PEERS)
        frames.extend(update(n, final) for n in (4, 3-source, source))
        data = bytearray(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            data += pack("<IIII", EPOCH+(4 if i >= 12 else 0), i, len(frame), len(frame))+frame
        result["histories"].append(dict(source=source, now=EPOCH+4, pcap=data.hex(),
                                        initial=first.hex(), final=last.hex()))
    return result


def examples():
    # The first two exercises share all network labels, but no keys.
    def fixture(label):
        return digest(b"IPvX/BOOTSTRAP-003/public example "+label)
    return [sample(fixture(seed), fixture(b"number"+group), fixture(b"registry"+group)[:20])
            for seed, group in ((b"alpha", b"A"), (b"beta", b"A"), (b"gamma", b"B"))]


def save(folder, record):
    folder.mkdir(mode=0o700)
    def write(name, data):
        with (folder/name).open("xb") as f:
            f.write(data)
    write("local.bin", bytes.fromhex(record["local"]))
    for h in record["histories"]:
        write(str(h["source"])+".pcap", bytes.fromhex(h["pcap"]))
    write("expected.json", encode(dict(profile=record["profile"], start=record["start"],
        histories=[{k:v for k,v in h.items() if k != "pcap"} for h in record["histories"]])))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_lab.py NEW_DIRECTORY")
    save(Path(sys.argv[1]), sample(secrets.token_bytes(32), secrets.token_bytes(32),
                                   secrets.token_bytes(20)))
