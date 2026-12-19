"""Run the offline STREAM-006 opening and hand only verified metadata to a local sink."""
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-003")]
from endpoint import BATCH, CHUNK, OpaqueReceiver
from exchange import exchange
import opening


CASES = (
    (1, 40961, "56f90bafac7545424fde4e4f8c1eedec7d87baeb4d68d4d247b650982768fc5a"),
    (2, 10241, "df397f0e4999cffbb3c61b4a31cb4820e00b7864e599c037a7fb4f1250b68746"),
)


def check(valid, reason):
    if not valid:
        raise ValueError(reason)


def build(directory):
    tool = directory/"opening"
    env = dict(os.environ, GOTOOLCHAIN="local", GOWORK="off", GOPROXY="off")
    subprocess.run(["go", "build", "-trimpath", "-o", tool, "opening.go"],
                   cwd=HERE, check=True, env=env, timeout=120)
    return tool


def packed(source, opens, contexts, receipts):
    return b"".join((source.to_bytes(32, "big"), *opens, *contexts, *receipts))


def compare(go, source, opens, contexts, receipts, valid):
    result = subprocess.run([go], input=packed(source, opens, contexts, receipts),
                            capture_output=True, timeout=5, env={})
    check(not result.stderr, "unexpected verifier diagnostic")
    if valid:
        a, b = opening.validate(source, opens, contexts, receipts)
        manifest = a.stream + a.total.to_bytes(8, "big") + a.digest
        check(result.returncode == 0 and result.stdout == manifest == opens[0][4:60],
              "Go and Python manifest disagreement")
        return a
    check(result.returncode == 1 and not result.stdout, "Go accepted invalid opening")
    try:
        opening.validate(source, opens, contexts, receipts)
    except ValueError:
        return
    raise ValueError("Python accepted invalid opening")


def negatives(source, opens, contexts, receipts):
    """Codec controls only. Never inject a modified request into a live BCP session."""
    a, b = opens
    yield source, (b, a), contexts, receipts
    yield source, opens, contexts[::-1], receipts
    yield source, opens, contexts, receipts[::-1]
    yield source, opens, contexts, (receipts[0], receipts[1][:-1])
    yield source, opens, contexts, (receipts[0], receipts[1]+b"\x00")
    yield source, (b"IXO2"+a[4:], b), contexts, receipts
    yield source, opens, contexts, (receipts[0], receipts[1][:96]+b"\x01"+receipts[1][97:])
    yield 3-source, opens, contexts, receipts
    other = sha256(b"alternate test context"+contexts[0]).digest()
    yield source, opens, contexts, (receipts[0], opening.receipt(source, b, (other, contexts[1])))
    # Construct internally consistent per-lane receipts for two discordant objects
    # and for a key shared between lanes. Pair validation must still fail.
    for modified in (b[:28]+sha256(b[28:60]).digest()+b[60:],
                     b[:20]+(1).to_bytes(8, "big")+b[28:],
                     b[:60]+a[60:92]+b[92:]):
        yield source, (a, modified), contexts, (receipts[0], opening.receipt(source, modified, contexts))


def handoff(directory, manifest, data, damaged):
    path = directory/("changed" if damaged else "received")
    with path.open("xb+") as f:
        receiver = OpaqueReceiver(f, manifest.total, manifest.digest)
        acks = 0
        for pos in range(0, len(data), CHUNK):
            first = (pos//BATCH)*BATCH
            chunk = data[pos:pos+CHUNK]
            last = pos+len(chunk) == len(data)
            if damaged and last:
                chunk = chunk[:-1]+bytes([chunk[-1] ^ 1])
                try:
                    receiver.accept(0, pos, first, pos, chunk)
                except ValueError:
                    check(receiver.frontier == manifest.total and not receiver.verified,
                          "unexpected rejection")
                    return
                raise ValueError("accepted changed file")
            ack = receiver.accept(0, pos, first, pos, chunk)
            expected = manifest.digest if last else (b"" if pos+len(chunk) == first+BATCH else None)
            check(ack == expected, "incorrect local ACK")
            acks += ack is not None
        check(receiver.verified, "unverified file")
    check(path.read_bytes() == data, "reopened file")
    return acks


def run_case(go, source, total, expected):
    data = shake_256(b"IPvX/STREAM-006/input\0"+bytes([source])).digest(total)
    digest = sha256(data).digest()
    check(digest.hex() == expected, "fixture digest")
    stream = secrets.token_bytes(16)
    keys = tuple(secrets.token_bytes(32) for _ in range(4))
    opens, contexts, receipts, paths = exchange(source, total, digest, stream, keys)
    manifest = compare(go, source, opens, contexts, receipts, True)
    check((manifest.stream, manifest.total, manifest.digest) == (stream, total, digest),
          "unexpected accepted manifest")
    rejected = 0
    for bad in negatives(source, opens, contexts, receipts):
        compare(go, *bad, False)
        rejected += 1
    check(rejected == 12, "control count")
    with tempfile.TemporaryDirectory() as work:
        acks = handoff(Path(work), manifest, data, False)
        handoff(Path(work), manifest, data, True)
    return dict(source=source, total=manifest.total, sha256=manifest.digest.hex(),
                paths=paths, open_lengths=list(map(len, opens)),
                receipt_lengths=list(map(len, receipts)), pair_controls_rejected=rejected,
                local_acks=acks, reopened=True, changed_file_rejected=True)


def main():
    with tempfile.TemporaryDirectory() as work:
        go = build(Path(work))
        for case in CASES:
            print(json.dumps(run_case(go, *case), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
