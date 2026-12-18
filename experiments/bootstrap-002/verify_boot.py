"""Audit the two BOOTSTRAP-002 captures together. No live links or actor keys."""
from contextlib import ExitStack, closing
from hashlib import sha256
import io
import json
from pathlib import Path
from struct import pack, unpack
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from link_record import PROFILE, PEERS, accept, question, registration
from bootstrap import Pins, Port, require
from network import EPOCH, START, S
from replay import audit, unique


def records(data, count):
    stream = io.BytesIO(data)
    require(stream.read(24) == pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1), "pcap header")
    frames, stamps = [], []
    for _ in range(count):
        fields = stream.read(16)
        require(len(fields) == 16, "missing record")
        sec, micros, n, original = unpack("<IIII", fields)
        require(0 < sec and micros < 1000000 and 60 <= n == original <= 1514, "capture fields")
        raw = stream.read(n)
        require(len(raw) == n, "short frame")
        frames.append(raw)
        stamps.append((sec, micros))
    require(not stream.read(1) and stamps == sorted(stamps), "extra records or timestamp order")
    return frames, stamps


def check_both(report, boot, data, *, expected_bytes=8193):
    require(expected_bytes in (8193, 1000000) and report["bytes"] == expected_bytes, "stream size")
    summary = report["bootstrap"]
    require(sha256(boot).hexdigest() == summary["sha256"] and
            sha256(data).hexdigest() == report["pcap_sha256"], "digest")
    frames, clock = records(boot, 15)
    require(summary["frames"] == len(frames) and summary["octets"] == sum(map(len, frames)), "totals")
    _, transfer = records(data, 4*((expected_bytes+127)//128)+23)
    require(clock[11] <= transfer[0] and transfer[-2] <= clock[12] <= clock[-1] <= transfer[-1],
            "ordering of boot and withdrawal")
    trust = report["test_trust"]
    pins = Pins(PROFILE, 0, START, tuple(bytes.fromhex(k) for k in trust["witnesses"]))
    rows, nonces, counts = [], set(), {}
    require(set(summary["pins"]) == {str(n) for n in PEERS}, "pin set")
    for n in PEERS:
        query, reply = frames[2*(n-1):2*n]
        nonce = question(n, query)[-32:]
        require(nonce not in nonces, "nonce reuse")
        nonces.add(nonce)
        pin = bytes.fromhex(summary["pins"][str(n)])
        rows.append(registration(n, query, pin, reply))
        counts[n] = [1, len(reply), 1, len(query), 0, 0]
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        ports = {n:stack.enter_context(closing(Port(Path(work)/str(n), pins, provision=True))) for n in PEERS}
        order = [*PEERS, S, report["destination_nft"], report["source_nft"]]
        for i, n in enumerate(order):
            initial = i < 4
            raw = frames[i+8]
            value = accept(ports[n], n, raw, now=EPOCH+(0 if initial else 4), trusted=True)
            require(value["registry"]["registrations"] == rows, "different device keys")
            require(value == trust["initial" if initial else "withdrawal"], "different checkpoint or proof")
            counts[n][2] += 1
            counts[n][3] += len(raw)
    expected = {}
    for n, counters in counts.items():
        expected[f"ibc{n}"] = counters
        expected[f"iba{n}"] = counters[2:4]+counters[:2]+[0,0]
    require(summary["counters"] == expected, "bootstrap link statistics")
    verified = audit(report, io.BytesIO(data))
    return dict(verified, bootstrap_frames=len(frames), devices=len(rows), finality_verified=False)


def verify(directory):
    def read(name, limit):
        with (directory/name).open("rb") as source:
            data = source.read(limit+1)
        require(len(data) <= limit, "size limit")
        return data
    report = json.loads(read("report.json", 65536), object_pairs_hook=unique)
    return check_both(report, read("boot.pcap", 24000), read("transfer.pcap", 440000))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_boot.py EVIDENCE_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])), indent=2))
