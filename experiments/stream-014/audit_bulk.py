"""Offline replay of complete IXB2 ingress groups for STREAM-014.

The disconnected site contributes no ingress for the lost DATA or ACK.
Sender observations must separately establish the timeout and ACK acceptance.
"""
from hashlib import sha256
import hmac
from io import BytesIO
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PCAP = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 1514, 1)
PACKET = struct.Struct("<IIII")
HEADER = struct.Struct(">4sBBH32sQQQ")
DATA, ACK = 1, 2
TOTAL, CHUNK, BATCH = 43_520, 1_280, 10_240
GRANT, EXTENDED = 4_000_000, 6_700_000


def require(ok, why):
    if not ok:
        raise ValueError(why)


def check_paths(paths, ends):
    require(len(paths) == len(ends) == 2, "lane count")
    content_keys = set()
    for path, end in zip(paths, ends, strict=True):
        nodes = path["nodes"]
        require(len(nodes) == 8 and all(type(n) is int and 1 <= n <= 255 for n in nodes)
                and len(set(nodes)) == 8 and {nodes[0], nodes[-1]} == {1, 2}, "node chain")
        require(path["until"] == GRANT, "initial grant")
        require(len(path["forward"]) == len(path["reverse"]) == 7, "link keys")
        keys = [path["context"], *path["forward"], *path["reverse"], end["data"], end["ack"]]
        require(all(type(k) is bytes and len(k) == 32 for k in keys), "key or context length")
        content_keys.update((end["data"], end["ack"]))
    a, b = paths
    require(a["nodes"][0] == b["nodes"][0] and a["context"] != b["context"] and
            set(a["nodes"][1:-1]).isdisjoint(b["nodes"][1:-1]), "lane separation")
    require(len(content_keys) == 4 and bytes(32) not in content_keys, "content key separation")


class Capture:
    def __init__(self, raw, paths, ends, fault):
        require(type(raw) is bytes and 0 < len(raw) < 500_000, "capture size")
        self.stream = BytesIO(raw)
        require(self.stream.read(len(PCAP)) == PCAP, "PCAP header")
        self.paths, self.ends = paths, ends
        self.until = (GRANT, EXTENDED if fault == "final" else GRANT)
        self.nonces = set()
        self.groups = []
        self.edges = self.octets = self.now = 0

    def packet(self, lane, size):
        record = self.stream.read(PACKET.size)
        require(len(record) == PACKET.size, "missing PCAP record")
        sec, us, captured, original = PACKET.unpack(record)
        require(captured == original == size, "PCAP length")
        now = sec * 1_000_000 + us
        require(us < 1_000_000 and self.now <= now < self.until[lane], "ingress time")
        self.now = now
        frame = self.stream.read(size)
        require(len(frame) == size, "short frame")
        self.edges += 1
        self.octets += size
        return frame

    def group(self, lane, kind, first, position, base, size):
        """Check each edge against the expected batch, then open its sealed bytes."""
        path = self.paths[lane]
        nodes = path["nodes"]
        links = path["forward"]
        if kind == ACK:
            nodes = nodes[::-1]
            links = path["reverse"][::-1]
        # All recorded groups traverse every edge. Sequence starts afresh
        # on lane 1, so each link in this direction has the same number.
        seq = 1 + ((position-base)//CHUNK if kind == DATA else (first-base)//BATCH)
        count = min(BATCH, TOTAL-first) // CHUNK
        for hop, key in enumerate(links):
            frame = self.packet(lane, 138 + size)
            eth = struct.pack(">5sB5sBH", b"\x02", nodes[hop+1], b"\x02", nodes[hop], 0x88b6)
            header = HEADER.pack(b"IXB2", kind, hop, count, path["context"], first, position, seq)
            require(frame[:78] == eth + header, "Ethernet or IXB2 header")
            require(hmac.compare_digest(frame[-32:], hmac.digest(key, frame[:-32], "sha256")),
                    "link authenticator")
            if hop == 0:
                start = self.now
                sealed = frame[78:-32]
            else:
                require(sealed == frame[78:-32], "sealed bytes changed in transit")

        nonce = sealed[:12]
        token = lane, kind, nonce
        require(token not in self.nonces, "repeated nonce")
        self.nonces.add(token)
        cipher = AESGCM(self.ends[lane]["data" if kind == DATA else "ack"])
        try:
            plain = cipher.decrypt(nonce, sealed[12:], header[:5] + header[6:56])
        except InvalidTag as exc:
            raise ValueError("content authenticator") from exc
        self.groups.append([lane, kind, first, position, start, self.now])
        return plain


def audit(raw, paths, ends, payload, fault):
    """Match the two planned interruptions to the supplied paths and file."""
    require(fault in ("prefix7", "final"), "fault")
    require(type(payload) is bytes and len(payload) == TOTAL, "file length")
    check_paths(paths, ends)
    trace = Capture(raw, paths, ends, fault)
    cut = 20_480 if fault == "prefix7" else 40_960
    delivered = bytearray()
    compared = acks = 0
    for first in range(0, TOTAL, BATCH):
        end = min(first+BATCH, TOTAL)
        lanes = (0, 1) if first == cut else (int(first > cut),)
        for lane in lanes:
            base = cut if lane else 0
            interrupted = lane == 0 and first == cut
            stop = 29_440 if interrupted and fault == "prefix7" else end
            for pos in range(first, stop, CHUNK):
                data = trace.group(lane, DATA, first, pos, base, CHUNK)
                if pos < len(delivered):
                    require(data == delivered[pos:pos+CHUNK], "changed retry")
                    compared += len(data)
                else:
                    require(pos == len(delivered) and data == payload[pos:pos+CHUNK],
                            "unexpected file bytes")
                    delivered.extend(data)
            if interrupted:
                continue
            require(len(delivered) == end, "incomplete batch")
            expected = sha256(delivered).digest() if end == TOTAL else b""
            ack = trace.group(lane, ACK, first, end, base, len(expected))
            require(ack == expected, "file digest")
            acks += 1

    require(not trace.stream.read(1), "trailing capture data")
    return dict(edges=trace.edges, octets=trace.octets, groups=trace.groups,
                compared_bytes=compared, accepted_acks=acks)
