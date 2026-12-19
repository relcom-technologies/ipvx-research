"""One-host lab only. Drive disposable roles via their public command interfaces."""
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

MASKS = (7, 11, 13, 14, 15)
SLOTS = range(1, 5)


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(raw):
    return sha256(raw).hexdigest()


def flip(raw, n=-1):
    out = bytearray(raw)
    out[n] ^= 1
    return bytes(out)


def selected(mask):
    return [s for s in SLOTS if mask & (1 << (s-1))]


def invoke(tool, args, data, reject=False):
    p = subprocess.run([tool, *map(str, args)], input=data, capture_output=True, timeout=10)
    if reject:
        require((p.returncode, p.stdout, p.stderr) == (1, b"", b"REJECT\n"),
                "expected clean refusal in "+args[0])
    else:
        require(p.returncode == 0 and not p.stderr, "command failed in "+args[0])
    return p.stdout


def exercise(tool, destination, source, stores):
    accepted, refused = [], []

    def ok(data, *args):
        result = invoke(tool, args, data)
        accepted.append(args[0])
        return result

    def reject(label, data, *args):
        invoke(tool, args, data, reject=True)
        refused.append(label)

    def home(role, slot):
        return stores/(role+str(slot))

    network, registry = secrets.token_hex(32), secrets.token_hex(20)
    roles = [(r, s) for r in ("witness", "device") for s in SLOTS]
    roster = b"".join(ok(b"", "init", r, s, source, home(r, s)) for r, s in roles)
    require(len(roster) == 384, "role lengths")
    pins = bytes.fromhex("49585033"+network+registry)+roster[:128]+b"".join(
        sha256(roster[i:i+64]).digest() for i in range(128, 384, 64))
    approved = digest(pins)
    # This harness stands in for local distribution. Real operators must
    # compare the entries independently, including SOURCE outside IXP3.
    witness, device = home("witness", 1), home("device", 1)
    reject("unbound signer", bytes(1176), "attest", witness)
    reject("unbound device", bytes(83), "enroll", device)
    reject("wrong local digest", pins, "bind", witness, digest(flip(pins)))
    wrong = flip(pins, 56)
    reject("wrong local slot", wrong, "bind", witness, digest(wrong))
    reject("shared role key", roster[:128]+roster[:32]+roster[160:], "roster", network, registry)
    for r, s in roles:
        local = ok(roster, "roster", network, registry)
        require(local == pins, "local pins")
        require(ok(local, "bind", home(r, s), approved) == b"", "binding output")
    reject("rebind", pins, "bind", witness, approved)
    queries = ok(pins, "questions")
    require(len(queries) == 332, "question count")
    pairs = []
    for s in SLOTS:
        q = queries[83*(s-1):83*s]
        answer = ok(q, "enroll", home("device", s))
        require(len(answer) == 211, "enrollment reply size")
        pairs.append(q+answer)
    enrollment = b"".join(pairs)
    reject("witness as device", queries[:83], "enroll", witness)
    reject("device as witness", enrollment, "attest", device)
    reject("misdirected challenge", queries[83:166], "enroll", device)
    reject("foreign profile", flip(queries[:83], 19), "enroll", device)
    reject("challenge suffix", queries[:84], "enroll", device)
    reject("changed challenge", flip(enrollment, 82), "attest", witness)
    reject("changed device reply", flip(enrollment), "attest", witness)
    reject("enrollment suffix", enrollment+b"!", "attest", witness)
    votes = {s: ok(enrollment, "attest", home("witness", s)) for s in SLOTS}
    require(all(len(v) == 129 and v[0] == s for s, v in votes.items()), "vote sizes")
    require(ok(enrollment, "attest", witness) == votes[1], "reopened vote")

    def combine(slots):
        return b"".join(votes[s] for s in slots)

    base = pins+enrollment
    signed = combine(SLOTS)
    for left, right in combinations(SLOTS, 2):
        reject(f"only {left} and {right}", base+combine([left, right]), "assemble", source)
    reject("duplicate vote", base+combine((1, 2, 1)), "assemble", source)
    reject("misattributed vote", base+bytes([4])+combine((1, 2, 3))[1:], "assemble", source)
    reject("first signature", base+flip(signed, 1), "assemble", source)
    reject("last signature", base+flip(signed), "assemble", source)
    reject("wrong withdrawal", base+signed, "assemble", 3-source)
    reject("extra byte", base+signed+b"!", "assemble", source)

    first = None
    for mask in MASKS:
        slots = selected(mask)
        raw = combine(reversed(slots))
        pcap = ok(base+raw, "assemble", source)
        require(len(pcap) == (8461 if mask == 15 else 8013), "capture length")
        require(pcap == ok(base+combine(slots), "assemble", source), "vote order")
        ids = json.loads(ok(pins+pcap, "check", source, approved))
        require(set(ids) == {"profile", "initial", "final"} and len(set(ids.values())) == 3,
                "unexpected identity")
        if first is None:
            first = ids
        require(ids == first, "different subset identities")
        reject(f"foreign source mask {mask}", pins+pcap, "check", 3-source, approved)
        reject(f"wrong pins mask {mask}", pins+pcap, "check", source, digest(flip(pins)))
        output = destination/f"{source}-{mask}"
        output.mkdir(mode=0o700)
        for name, value in (("local.bin", pins), ("source.txt", f"{source}\n".encode()),
                            ("roster.bin", roster), ("enroll.bin", enrollment),
                            ("votes.bin", raw), ("boot.pcap", pcap)):
            with (output/name).open("xb") as f:
                f.write(value)
    return dict(source=source, local_sha256=approved, accepted=accepted, refusals=refused, **first)


def series(tool, root):
    require(tool.is_absolute() and tool.is_file() and root.is_absolute(), "absolute paths")
    root.mkdir(mode=0o700)
    reports = []
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as work:
            reports.append(exercise(tool, root, source, Path(work)))
    require(reports[0]["profile"] != reports[1]["profile"], "deployment collision")
    # No key store is required beyond this point.
    for source in (1, 2):
        other = (root/f"{3-source}-7"/"local.bin").read_bytes()
        for mask in MASKS:
            path = root/f"{source}-{mask}"
            pins = (path/"local.bin").read_bytes()
            pcap = (path/"boot.pcap").read_bytes()
            got = json.loads(invoke(tool, ("check", source, digest(pins)), pins+pcap))
            require(got == {k: reports[source-1][k] for k in ("profile", "initial", "final")},
                    "review after disposal")
            invoke(tool, ("check", source, digest(other)), other+pcap, reject=True)
    return dict(runs=reports, reopened=10, foreign_refusals=10)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: rehearse.py ABSOLUTE_BINARY NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    print(json.dumps(series(Path(sys.argv[1]), Path(sys.argv[2])), sort_keys=True, indent=2))
