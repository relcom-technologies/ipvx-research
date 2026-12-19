"""Independent expected bytes from retained public captures, without signing."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack

HERE = Path(__file__).resolve().parent
LAB = "experiments/bootstrap-009/"
EARLY = "experiments/bootstrap-007/"
MASKS = (7, 11, 13, 14, 15)


def digest(data):
    return sha256(data).hexdigest()


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def frames(raw):
    check(raw[:24] == bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"), "header")
    pos = 24
    records = []
    for i in range(15):
        stamp, us, n, length = unpack("<IIII", raw[pos:pos+16])
        check((stamp, us) == (2000000000+(4 if i >= 12 else 0), i)
              and 60 <= n == length <= 1514, "capture format")
        pos += 16
        records.append(raw[pos:pos+n])
        pos += n
    check(pos == len(raw), "capture length")
    return records


def rebuild(raw, records):
    result = raw[:24]
    for i, frame in enumerate(records):
        stamp = 2000000000+(4 if i >= 12 else 0)
        result += pack("<IIII", stamp, i, len(frame), len(frame))+frame
    return result


def group(raw, second):
    # Rotate first votes and reverse second votes to avoid relying on input order.
    votes = [raw[i:i+1]+raw[i+1+64*second:i+65+64*second] for i in range(0, len(raw), 129)]
    ordered = votes[::-1] if second else votes[1:]+votes[:1]
    return bytes([len(votes)])+b"".join(ordered)


def recovered(read, source):
    mask = 14 if source == 1 else 7
    base = LAB+"evidence/registry/"
    path = base+f"{source}-{mask}/"
    first = read(base+f"{source}-first.bin")
    second = group(read(path+"votes.bin"), True)
    pc = read(path+"boot.pcap")
    records = frames(pc)
    check(first[::65] == b"\x01\x02\x03\x04", "initial order")
    signatures = b"".join(first[i+1:i+65] for i in range(0, 260, 65))
    for i in range(8, 12):
        raw = records[i]
        check(raw[190] == mask and len(raw) == 939, "paired input")
        records[i] = raw[:20]+pack(">H", 425)+raw[22:190]+b"\x0f"+signatures+raw[383:]
    reports = json.loads(read(LAB+f"evidence/paths-{source}.json"))
    for relay in (3, 4):
        observed = reports["changes"][str(relay)]
        check(records[relay+7].hex() == observed["initial_update"], "initial relay envelope")
        later = bytearray(records[12])
        later[5] = later[18] = relay
        check(later.hex() == observed["update"], "successor relay envelope")
    return (read(path+"local.bin")+read(path+"enroll.bin")+b"\4"+first+second, rebuild(pc, records))


def corpus(read):
    cases = []

    def add(source, data, label, expected=None):
        cases.append((source, data, label, expected))

    for source in (1, 2):
        paths = {m: EARLY+f"evidence/{source}-{m}/" for m in MASKS}
        base = read(paths[15]+"local.bin")+read(paths[15]+"enroll.bin")
        votes = {m: read(prefix+"votes.bin") for m, prefix in paths.items()}
        pcaps = {m: read(prefix+"boot.pcap") for m, prefix in paths.items()}
        # Each retained height is used verbatim, including signatures and proofs.
        for a in MASKS:
            for b in MASKS:
                data = base+group(votes[a], False)+group(votes[b], True)
                capture = rebuild(pcaps[a], frames(pcaps[a])[:12]+frames(pcaps[b])[12:])
                add(source, data, f"masks {a}/{b}", capture)
        data, capture = recovered(read, source)
        add(source, data, "recovered", capture)

        a, b = group(votes[15], False), group(votes[15], True)
        for stage, group_bytes in enumerate((a, b), 1):
            def bad(label, value):
                groups = value+b if stage == 1 else a+value
                add(source, base+groups, f"height {stage} {label}")

            bad("two signatures", b"\2"+group_bytes[1:131])
            bad("five claimed", b"\5"+group_bytes[1:])
            bad("slot zero", group_bytes[:1]+b"\0"+group_bytes[2:])
            bad("slot five", group_bytes[:1]+b"\5"+group_bytes[2:])
            bad("duplicate", group_bytes[:66]+group_bytes[1:66]+group_bytes[131:])
            bad("last signature", group_bytes[:-1]+bytes([group_bytes[-1]^1]))
            bad("other height", b if stage == 1 else a)
        add(source, base+a+b[:-1], "truncation")
        add(source, base+a+b+b"!", "trailing byte")
        add(3-source, base+a+b, "wrong direction")
        foreign = read(EARLY+f"evidence/{3-source}-15/local.bin")
        add(source, foreign+base[312:]+a+b, "other deployment")
        add(source, base[:312]+base[606:]+base[312:606]+a+b, "enrollment order")
        add(source, base[:-1]+bytes([base[-1]^1])+a+b, "device signature")
    cases.sort(key=lambda c: sha256(bytes([c[0]])+c[1]).digest())
    check(len(cases) == len({(s, d) for s, d, _, _ in cases}) == 92, "case inventory")
    return cases


def exercise(cases):
    manifest, responses, files = [], [], {}
    for i, (src, data, _, capture) in enumerate(cases, 1):
        name = f"case-{i:03}.bin"
        files[name] = data
        manifest.append(dict(id=i, source=src, sha256=digest(data)))
        responses.append(dict(id=i, code="ACCEPT" if capture else "REJECT",
                              capture=digest(capture) if capture else ""))
    files["cases.json"] = encode(dict(schema="BOOTSTRAP-009/1", cases=manifest))
    result = dict(cases_sha256=digest(files["cases.json"]), answers=responses)
    files["answer-template.json"] = encode(dict(result, answers=[
        dict(id=r["id"], code="", capture="") for r in responses]))
    return files, encode(result)


def local_read(name):
    return (HERE.parents[1]/name).read_bytes()
