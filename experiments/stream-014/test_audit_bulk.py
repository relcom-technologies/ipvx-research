"""Generate small local IXB2 traces without running the transfer processes."""
from hashlib import sha256
import hmac
import struct
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from audit_bulk import audit


FILE = bytes(i % 251 for i in range(43_520))
CHAINS = ([1, 5, 6, 9, 14, 20, 22, 2], [1, 23, 24, 28, 35, 40, 42, 2])


def capture(fault="prefix7", reverse=False, flaw=None):
    raw = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 1514, 1))
    paths, ends = [], []
    now = 100
    # (first batch index, number of delivered chunks in successive batches)
    attempts = ((0, [8, 8, 7]), (2, [8, 8, 2])) if fault == "prefix7" else (
        (0, [8, 8, 8, 8, 2]), (4, [2]))
    for lane, (start, chunks) in enumerate(attempts):
        if lane:
            now += 1_000_000 if fault == "prefix7" else 5_000_000
        chain = CHAINS[lane][::-1] if reverse else CHAINS[lane][:]
        keys = [sha256(bytes([lane, i])).digest() for i in range(17)]
        paths.append(dict(nodes=chain, context=keys[0], until=4_000_000,
                          forward=keys[1:8], reverse=keys[8:15]))
        ends.append(dict(data=keys[15], ack=keys[16]))
        sequences = {1: 0, 2: 0}
        for batch, n in enumerate(chunks, start):
            first = batch * 10_240
            count = 2 if batch == 4 else 8
            records = [(1, p, FILE[p:p+1280]) for p in range(first, first+n*1280, 1280)]
            last_primary = lane == 0 and batch == len(chunks)-1
            if not last_primary or flaw == "extra":
                digest = sha256(FILE).digest() if batch == 4 else b""
                if digest and flaw == "digest":
                    digest = bytes(32)
                records.append((2, first+count*1280, digest))

            for kind, pos, body in records:
                sequences[kind] += 1
                seq = sequences[kind]
                nonce = seq.to_bytes(12, "big")
                if flaw == "nonce" and lane == 1 and kind == 1 and seq == 2:
                    nonce = (1).to_bytes(12, "big")
                if flaw == "duplicate" and lane == 1 and pos == first and seq == 1:
                    body = bytes(1280)
                if flaw == "batch" and last_primary:
                    count = n
                header = struct.pack(">4sBBH32sQQQ", b"IXB2", kind, 0, count, keys[0], first, pos, seq)
                aad = header[:5] + header[6:56]
                sealed = nonce + AESGCM(keys[14+kind]).encrypt(nonce, body, aad)
                if flaw == "gcm":
                    sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])
                for hop in range(7):
                    index = hop if kind == 1 else 6-hop
                    src, dst = chain[index:index+2]
                    if kind == 2:
                        src, dst = dst, src
                    key = keys[index + (1 if kind == 1 else 8)]
                    eth = bytes([2, 0, 0, 0, 0, dst, 2, 0, 0, 0, 0, src, 0x88, 0xb6])
                    frame = bytearray(eth + header + sealed)
                    frame[19] = hop
                    if hop == 4 and flaw in ("address", "sequence", "sealed"):
                        frame[{"address": 5, "sequence": 77, "sealed": 104}[flaw]] ^= 1
                    frame.extend(hmac.digest(key, frame, "sha256"))
                    if flaw == "link" and hop == 5 and lane and kind == 2:
                        frame[-1] ^= 1
                    raw.extend(struct.pack("<IIII", *divmod(now, 1_000_000), len(frame), len(frame)))
                    raw.extend(frame)
                    now += 1
    return bytes(raw), paths, ends, FILE, fault


class BulkReplay(unittest.TestCase):
    def test_complete_groups(self):
        for fault, edges, octets, compared, cut in (
                ("prefix7", 322, 412_020, 8_960, 20_480),
                ("final", 287, 362_390, 2_560, 40_960)):
            for reverse in (False, True):
                with self.subTest(fault=fault, reverse=reverse):
                    summary = audit(*capture(fault, reverse))
                    groups = summary.pop("groups")
                    self.assertEqual(summary, dict(edges=edges, octets=octets,
                                                   compared_bytes=compared, accepted_acks=5))
                    self.assertEqual(len(groups)*7, edges)
                    self.assertEqual(groups[0], [0, 1, 0, 0, 100, 106])
                    self.assertEqual(groups[-1][:4], [1, 2, 40_960, 43_520])
                    retry = next(i for i, g in enumerate(groups) if g[0])
                    self.assertEqual(groups[retry][:4], [1, 1, cut, cut])
                    self.assertEqual(groups[retry-1][:4], [0, 1, cut, cut+compared-1280])

    def test_authenticated_contents(self):
        for flaw, reason in (("address", "header"), ("sequence", "header"), ("batch", "header"),
                             ("sealed", "in transit"), ("link", "link authenticator"),
                             ("nonce", "nonce"), ("gcm", "content authenticator"),
                             ("digest", "file digest"), ("duplicate", "changed retry")):
            with self.subTest(flaw=flaw), self.assertRaisesRegex(ValueError, reason):
                audit(*capture(flaw=flaw))

    def test_missing_and_unexpected_frames(self):
        for fault in ("prefix7", "final"):
            raw, *inputs = capture(fault)
            for bad in (raw[1:], raw[:-1], raw+b"x", raw[:24]+raw[24+16+1418:]):
                with self.assertRaises(ValueError):
                    audit(bad, *inputs)
            with self.assertRaises(ValueError):
                audit(*capture(fault, flaw="extra"))
            with self.assertRaises(ValueError):
                audit(raw, *inputs[:2], bytes(len(FILE)), fault)

    def test_path_and_key_binding(self):
        for part in ("overlap", "reverse", "data", "context", "grant"):
            raw, paths, ends, payload, fault = capture()
            if part == "overlap":
                paths[1]["nodes"][2] = paths[0]["nodes"][2]
            elif part == "reverse":
                paths[1]["reverse"].reverse()
            elif part == "data":
                ends[1]["data"] = ends[0]["data"]
            elif part == "context":
                paths[0]["context"] += b"x"
            else:
                paths[1]["until"] += 1
            with self.subTest(part=part), self.assertRaises(ValueError):
                audit(raw, paths, ends, payload, fault)

    def test_ingress_order_and_expiry(self):
        for fault, until in (("prefix7", 4_000_000), ("final", 6_700_000)):
            raw, *inputs = capture(fault)
            last = len(raw)-16-170
            for offset, sec, us in ((24, 0, 1_000_000), (24+16+1418, 0, 99),
                                    (24, 4, 0), (last, *divmod(until, 1_000_000))):
                altered = bytearray(raw)
                struct.pack_into("<II", altered, offset, sec, us)
                with self.assertRaisesRegex(ValueError, "ingress time"):
                    audit(bytes(altered), *inputs)
            # Equal ingress times and a final ACK just before expiry are legal.
            altered = bytearray(raw)
            struct.pack_into("<II", altered, 24+16+1418, 0, 100)
            struct.pack_into("<II", altered, last, *divmod(until-1, 1_000_000))
            audit(bytes(altered), *inputs)


if __name__ == "__main__":
    unittest.main()
