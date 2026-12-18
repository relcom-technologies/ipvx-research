"""Reconstruct the public BOOTSTRAP-002 corpus. No network or operational keys."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-001"))
from kit import encode, load

KEYS = [Ed25519PrivateKey.from_private_bytes(sha256(b"INTEROP-002 public test "+bytes([i])).digest())
        for i in range(4)]
PUBLIC = [k.public_key().public_bytes_raw().hex() for k in KEYS]
DOMAIN = b"IPvX/BOOTSTRAP-001\0"


def split(raw):
    records = []
    pos = 24
    while pos < len(raw):
        sec, us, n, original = unpack_from("<IIII", raw, pos)
        pos += 16
        frame = raw[pos:pos+n]
        if len(frame) != n or n != original or n > 1514:
            raise ValueError("capture")
        records.append((sec, us, frame))
        pos += n
    if len(records) != 15:
        raise ValueError("count")
    return records


def change(value, at):
    edited = bytearray(value)
    edited[at] ^= 1
    return bytes(edited)


def repack(pcap, transform):
    data = bytearray(pcap[:24])
    for i, (sec, us, frame) in enumerate(split(pcap)):
        result = transform(i, frame)
        data += pack("<IIII", sec, us, len(result), len(result)) + result
    return bytes(data)


def endorse(pcap, masks, alter=None):
    """Use only the documented public test identities, preserving all device signatures."""
    def sign(i, frame):
        if i < 8:
            return frame
        if frame[14:18] != b"IXU2" or frame[20:22] != b"\x01\x69":
            raise ValueError("expected captured three-signature update")
        body = frame[22:190]
        if alter is not None and i == alter[0]:
            body = change(body, alter[1])
        mask = masks[(i-8) % len(masks)]
        cert = body + bytes([mask]) + b"".join(k.sign(DOMAIN+body)
                                               for j, k in enumerate(KEYS) if mask & (1 << j))
        return frame[:20] + pack(">H", len(cert)) + cert + frame[22+361:]
    return repack(pcap, sign)


def materials():
    items = []
    for source, folder in enumerate(("a", "b"), 1):
        where = HERE.parent/"bootstrap-002"/"evidence"/folder
        report = load(where/"report.json")
        raw = (where/"boot.pcap").read_bytes()
        if sha256(raw).hexdigest() != report["bootstrap"]["sha256"] or report["source_nft"] != source:
            raise ValueError("source binding")
        devices = [report["bootstrap"]["pins"][str(n)] for n in range(1, 5)]
        witnesses = report["test_trust"]["witnesses"]
        initial, final = report["initial_checkpoint"], report["final_checkpoint"]

        def add(reason, valid=False, pcap=raw, **overrides):
            case = dict(pcap=pcap.hex(), source=source, devices=devices, witnesses=witnesses,
                        now=2000000004, trusted=True)
            case.update(overrides)
            answer = dict(code="ACCEPT" if valid else "REJECT",
                          initial=initial if valid else "", final=final if valid else "")
            items.append((case, answer, reason))

        add("recorded", True)
        add("last valid name second", True, now=2000000299)
        add("four witnesses", True, endorse(raw, [15]), witnesses=PUBLIC)
        add("rotating quorum subsets", True, endorse(raw, [7, 11, 13, 14, 15]), witnesses=PUBLIC)
        add("untrusted time", trusted=False)
        add("name expiry", now=2000000300)
        add("future checkpoint", now=1999999994)
        add("stale checkpoint", now=2000001801)
        add("wrong direction", source=3-source)
        add("wrong device", devices=devices[1:]+devices[:1])
        add("repeated witness", witnesses=witnesses[:3]+[witnesses[1]])
        add("truncated capture", pcap=raw[:-1])
        add("extra octet", pcap=raw+b"\0")
        add("wrong link type", pcap=change(raw, 20))
        for reason, index, offset in (("challenge", 0, 51), ("enrollment", 3, -1), ("issuer port", 9, 5),
                                      ("witness signature", 10, 191), ("registration", 11, 383),
                                      ("name proof", 14, -1)):
            add(reason, pcap=repack(raw, lambda i, f: change(f, offset) if i == index else f))
        add("two signatures", pcap=endorse(raw, [3]), witnesses=PUBLIC)
        for reason, field in (("signed wrong predecessor", 52), ("signed wrong state", 84),
                              ("signed wrong naming root", 136)):
            add(reason, pcap=endorse(raw, [7], (12, field)), witnesses=PUBLIC)

    cases, answers, notes = [], [], []
    for i, (case, answer, note) in enumerate(sorted(items, key=lambda row: sha256(encode(row[0])).digest()), 1):
        cases.append(dict(case, id=i))
        answers.append(dict(answer, id=i))
        notes.append(note)
    request = dict(schema="INTEROP-002/1", cases=cases)
    oracle = dict(request_sha256=sha256(encode(request)).hexdigest(), answers=answers)
    return request, oracle, notes


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: generate.py EMPTY_NEW_DIRECTORY")
    directory = Path(sys.argv[1])
    request, oracle, _ = materials()
    directory.mkdir(mode=0o700)
    for name, value in [("cases", request), ("oracle", oracle)]:
        with (directory/(name+".json")).open("xb") as output:
            output.write(encode(value))
    print(oracle["request_sha256"])
