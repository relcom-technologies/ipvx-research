"""Use public signed histories and a temporary single-writer relay store."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from notice14 import NoticeReader, pack_notice, parse_notice
from audit7 import EPOCH, ether, provision
from bootstrap import BODY, DOMAIN, digest
from test_link11 import Relay

ROOT = Path(__file__).resolve().parents[1]


def history(source=1, relay=3):
    doc = json.loads((ROOT/f"bootstrap-013/evidence/chain-{source}.json").read_bytes())
    return bytes.fromhex(doc["local"]), [bytes.fromhex(pair[relay-3]) for pair in doc["updates"]]


def changed(raw, offset):
    copy = bytearray(raw)
    copy[offset] ^= 1
    return bytes(copy)


class Wire(unittest.TestCase):
    def test_public_updates(self):
        for relay in (3, 4):
            for source in (1, 2):
                local, frames = history(source, relay)
                for height, frame in enumerate(frames[1:], 2):
                    raw = pack_notice(relay, frame)
                    self.assertEqual(raw, ether(relay)+b"IXN4"+frame[22:383])
                    self.assertEqual(len(raw), 379)
                    head = parse_notice(local, relay, raw)
                    self.assertEqual(head.height, height)
                    self.assertEqual(head.identity, digest(DOMAIN+frame[22:190]))

    def test_exact_framing(self):
        local, (first, full, *_) = history()
        raw = pack_notice(3, full)
        for slot in (False, 3.0, 1, 2, 4, 5):
            with self.assertRaises(ValueError):
                pack_notice(slot, full)
            with self.assertRaises(ValueError):
                parse_notice(local, slot, raw)
        for bad in (first, full[:-1], full+b"x", bytearray(full), raw, b"",
                    full[:19]+b"\x03"+full[20:],
                    *(changed(full, i) for i in (0, 6, 12, 14, 18, 21, 22, 190))):
            with self.assertRaises(ValueError):
                pack_notice(3, bad)
        for bad in (raw[:-1], raw+b"x", bytearray(raw), full, b"",
                    *(changed(raw, i) for i in (0, 6, 13, 14, 18, 54, 186, 187, 251, 315, -1))):
            with self.assertRaises(ValueError):
                parse_notice(local, 3, bad)
        for bad in (local[:-1], history(2)[0], local[:56]+local[88:120]+local[88:]):
            with self.assertRaises(ValueError):
                parse_notice(bad, 3, raw)

    def test_signed_boundaries_and_all_masks(self):
        local, (_, frame, *_) = history()
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        local = local[:56]+b"".join(k.public_key().public_bytes_raw() for k in keys)+local[184:]
        pins = provision.parse(local)

        def signed(h, t, mask=15, namespace=pins.namespace, root=b"r"*32):
            body = BODY.pack(b"IXB1", pins.profile, h, EPOCH+t, pins.start,
                             b"s"*32, namespace, root)
            votes = b"".join(k.sign(DOMAIN+body) for i, k in enumerate(keys) if mask & (1 << i))
            return ether(3)+b"IXN4"+body+bytes([mask])+votes

        for mask in (7, 11, 13, 14, 15):
            raw = signed(8, 21, mask)
            self.assertEqual(parse_notice(local, 3, raw).timestamp, EPOCH+21)
            size = len(raw)-18
            full = frame[:20]+size.to_bytes(2, "big")+raw[18:]+frame[-556:]
            self.assertEqual(pack_notice(3, full), raw)
        self.assertEqual(parse_notice(local, 3, signed(2, 1)).height, 2)
        for raw in (signed(1, 1), signed(9, 21), signed(2, 0), signed(8, 22),
                    signed(2, 1, 3), signed(2, 1, 23), signed(2, 1, namespace=changed(pins.namespace, 0)),
                    signed(2, 1, root=bytes(32)), changed(signed(2, 1), -1)):
            with self.assertRaises(ValueError):
                parse_notice(local, 3, raw)


class Frontier(unittest.TestCase):
    def start(self, local, first):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.relay = r = Relay(Path(tmp.name)/"port", local, first)
        self.addCleanup(lambda: r.port.close())
        with self.assertRaisesRegex(ValueError, "commissioning"):
            NoticeReader(r, changed(local, 184))
        return NoticeReader(r, local)

    def test_gap_repeat_and_full_install(self):
        local, (h1, h2, h3, *_) = history()
        reader = self.start(local, h1)
        self.relay.ms = 4000
        self.assertEqual(reader.observe()[0]["code"], "ACTIVE")
        for frame in (h3, h2, h3):
            reader.notice(pack_notice(3, frame))
            reader.reopen()
            self.assertEqual(reader.state(), dict(target=3, contiguous=1, installed=1))
            self.assertIsNone(reader.observe()[1])
        self.assertEqual(reader.update(h2), "INSTALLED")
        self.assertEqual(reader.state(), dict(target=3, contiguous=2, installed=2))
        self.assertIsNone(reader.observe()[1])
        self.relay.ms = 5000
        self.assertEqual(reader.update(h3), "INSTALLED")
        reader.notice(pack_notice(3, h2))
        reader.reopen()
        self.assertEqual(reader.state(), dict(target=3, contiguous=3, installed=3))
        self.assertEqual(reader.observe()[1], digest(DOMAIN+h3[22:190]))

    def test_mismatch_and_old_clock(self):
        local, (h1, h2, *rest) = history()
        reader = self.start(local, h1)
        self.relay.ms = 3000
        for raw in (changed(pack_notice(3, h2), -1), pack_notice(3, rest[-1]),
                    pack_notice(3, history(2)[1][1])):
            with self.assertRaises(ValueError):
                reader.notice(raw)
            self.assertEqual(reader.state(), dict(target=1, contiguous=1, installed=1))
            self.assertEqual(reader.observe()[0]["code"], "ACTIVE")
        reader.reopen()
        self.relay.ms = 2999
        with self.assertRaisesRegex(ValueError, "rollback"):
            reader.notice(pack_notice(3, h2))
        self.assertIsNone(reader.observe()[1])

    def test_conflict_between_notice_and_update_survives_reopen(self):
        raw = (ROOT/"bootstrap-010/conflict.bin").read_bytes()
        reader = self.start(raw[:312], raw[312:1315])
        self.relay.ms = 4000
        reader.notice(pack_notice(3, raw[1315:2254]))
        reader.reopen()
        with self.assertRaisesRegex(ValueError, "conflict"):
            reader.update(raw[2254:])
        self.assertIsNone(reader.observe()[1])
        with self.assertRaisesRegex(ValueError, "conflict"):
            reader.reopen()
        self.assertIsNone(reader.observe()[1])

    def test_failure_to_persist_blocks_use(self):
        local, (h1, h2, *_) = history()
        reader = self.start(local, h1)
        self.relay.ms = 3000
        self.assertEqual(reader.observe()[0]["code"], "ACTIVE")
        self.relay.port.db.execute("PRAGMA query_only=ON")
        with self.assertRaises(sqlite3.Error):
            reader.notice(pack_notice(3, h2))
        self.assertIsNone(reader.observe()[1])
        with self.assertRaisesRegex(ValueError, "storage fault"):
            reader.reopen()


if __name__ == "__main__":
    unittest.main()
