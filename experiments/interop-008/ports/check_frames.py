"""Check complete test traces without starting either endpoint or the relay."""
from hashlib import sha256
import hmac
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture import BATCH, CASES, CHUNK, GRANT, PACKET, PCAP, TOTAL, fixtures, payload, require


def schedule(fault):
    """Expected lane, logical start and first byte, derived before reading the trace."""
    first = 20480 if fault == "prefix7" else 40960
    lane, now = 0, 1000
    for start in range(0, TOTAL, BATCH):
        yield lane, now, start
        if start == first:
            lane = 1
            now += 5_000_000 if fault == "final" else 1_000_000
            yield lane, now, start
        now += 1000


class Trace:
    def __init__(self, raw, source, label):
        require(0 < len(raw) < 500_000, "trace size")
        self.raw = BytesIO(raw)
        require(self.raw.read(len(PCAP)) == PCAP, "PCAP header")
        self.paths, self.ends = fixtures(source, label)
        self.sequences = [[0, 0], [0, 0]]
        self.nonces = set()
        self.frames = self.octets = 0
        self.deadlines = [GRANT, GRANT]

    def check_time(self, lane, first, at, observed):
        require(0 <= at < self.deadlines[lane], "grant")
        require(observed == at, "PCAP packet")

    def group(self, lane, side, at, first, position, plain, hops=7):
        """One issued record, captured once per edge in the direction of travel."""
        path = self.paths[lane]
        require(type(hops) is int and 1 <= hops <= 7, "group length")
        nodes = path["nodes"][::-1] if side else path["nodes"]
        keys = path["reverse"][::-1] if side else path["forward"]
        self.sequences[lane][side] += 1
        seq = self.sequences[lane][side]
        count = min(8, (TOTAL-first+CHUNK-1)//CHUNK)
        sealed = None
        for hop in range(hops):
            size = 138 + len(plain)
            packet = self.raw.read(PACKET.size)
            require(len(packet) == PACKET.size, "PCAP packet")
            sec, usec, captured, original = PACKET.unpack(packet)
            require(usec < 1_000_000 and captured == original == size, "PCAP packet")
            self.check_time(lane, first, at, sec*1_000_000 + usec)
            frame = self.raw.read(size)
            require(len(frame) == size, "truncated edge")
            eth = struct.pack(">5sB5sBH", b"\x02", nodes[hop+1], b"\x02", nodes[hop], 0x88b6)
            header = struct.pack(">4sBBH32sQQQ", b"IXB2", 1+side, hop, count,
                                 path["context"], first, position, seq)
            require(frame[:78] == eth+header, "address, hop or header")
            require(hmac.compare_digest(frame[-32:], hmac.digest(keys[hop], frame[:-32], "sha256")),
                    "link authenticator")
            if hop == 0:
                sealed = frame[78:-32]
                nonce = sealed[:12]
                require((lane, side, nonce) not in self.nonces, "repeated nonce")
                self.nonces.add((lane, side, nonce))
                cipher = AESGCM(self.ends[lane]["ack" if side else "data"])
                opened = cipher.decrypt(nonce, sealed[12:], header[:5]+header[6:56])
                require(opened == plain, "unexpected content")
            else:
                require(sealed == frame[78:-32], "payload changed in transit")
            self.frames += 1
            self.octets += size
        return frame


def replay(trace, source, fault):
    require((source, fault) in CASES, "unknown scenario")
    data = payload(source)
    digest = sha256(data).digest()
    for lane, now, first in schedule(fault):
        if lane == 1 and fault == "final":
            trace.deadlines[1] = 6_000_000
        end = min(first+BATCH, TOTAL)
        for pos in range(first, end, CHUNK):
            trace.group(lane, 0, now, first, pos, data[pos:pos+CHUNK])
        if lane == 0 and fault == "prefix7" and first == 20480:
            continue
        trace.group(lane, 1, now+1, first, end, digest if end == TOTAL else b"")
    require(not trace.raw.read(1), "trailing packet or octet")
    counts = [sum(pair[i] for pair in trace.sequences) for i in range(2)]
    require(counts == ([41, 5] if fault == "prefix7" else [34, 6]), "record counts")
    return dict(data=counts[0], acks=counts[1], edges=trace.frames, octets=trace.octets,
                sha256=digest.hex(), pcap_sha256=sha256(trace.raw.getvalue()).hexdigest())


def audit(raw, source, fault, label):
    return replay(Trace(raw, source, label), source, fault)


def unique(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs), "duplicate key")
    return row


def check_results(directory, read_case, *, inputs=()):
    with (directory/"results.json").open("rb") as stream:
        manifest = stream.read(16385)
    require(len(manifest) <= 16384, "manifest size")
    index = json.loads(manifest.decode("utf-8"), object_pairs_hook=unique)
    require(type(index) is list and len(index) == len(CASES), "case count")
    ids = set()
    for (source, fault), row in zip(CASES, index, strict=True):
        require(type(row) is dict and all(k in row for k in inputs), "missing case inputs")
        label = bytes.fromhex(row["label"])
        require(label.hex() == row["label"] and label not in ids, "invalid or reused run label")
        ids.add(label)
        pcap = directory/f"{source}-{fault}.pcap"
        with pcap.open("rb") as stream:
            extra = {name: row[name] for name in inputs}
            observed = read_case(stream.read(500_000), source, fault, label, **extra)
        # These fields come from the supervisor and cannot be inferred from PCAP.
        expected = dict(sender=source, fault=fault, label=label.hex(),
                        file_sha256=observed["trace"]["sha256"], accepted_acks=5,
                        compared_bytes=8960 if fault == "prefix7" else 1, **observed)
        require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                "inconsistent report or field types")
    return sum(row["trace"]["edges"] for row in index)


def check(directory):
    return check_results(directory, lambda *args: dict(trace=audit(*args)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_frames.py EVIDENCE_DIRECTORY")
    print(check(Path(sys.argv[1])), "edge frames checked")
