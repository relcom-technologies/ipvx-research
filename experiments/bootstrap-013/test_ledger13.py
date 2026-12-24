"""Reopen signed public histories and exercise independent storage and clock rules."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ledger13 import Ledger
from bootstrap import BODY, DOMAIN, digest
from link_record import encode
from network import EPOCH, issue, registry
import provision

EXPERIMENTS = Path(__file__).resolve().parents[1]
CLOCK = bytes(range(128))


def public(source=1, relay=3):
    doc = json.loads((EXPERIMENTS/f"bootstrap-012/evidence/chain-{source}.json").read_text())
    return bytes.fromhex(doc["local"]), [bytes.fromhex(pair[relay-3]) for pair in doc["updates"]]


def identity(frame):
    return digest(DOMAIN+frame[22:22+BODY.size])


def disposable():
    """Construct fully signed cases with custom links, votes, times and selectors."""
    local, frames = public()
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    local = local[:56]+b"".join(k.public_key().public_bytes_raw() for k in keys)+local[184:]
    p = provision.parse(local)
    pairs = frames[0][-556:-300]
    rows = [[pairs[i:i+32].hex(), pairs[i+32:i+64].hex()] for i in range(0, 256, 64)]

    def update(h, t, previous, selector=0, mask=7):
        state = registry(rows, [selector, 3-selector] if selector else None)
        bundle, _ = issue(keys, state, h, EPOCH+t, previous, profile=p.profile, namespace=p.namespace)
        body = bytes.fromhex(bundle["record"])[:BODY.size]
        votes = b"".join(k.sign(DOMAIN+body) for i, k in enumerate(keys) if mask & (1 << i))
        bundle["record"] = (body+bytes([mask])+votes).hex()
        return encode(3, bundle)

    return local, update, update(1, 0, p.start, mask=15)


class RegistryStorage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"local.db"
        self.local, self.frames = public()

    def ledger(self, create=False):
        return closing(Ledger(self.path, self.local, 3, CLOCK, create=create))

    def test_explicit_creation_one_writer_and_binding(self):
        with self.assertRaises(ValueError):
            self.ledger()
        self.assertFalse(self.path.exists())
        with self.ledger(True) as db:
            self.assertEqual(db.state(), dict(target=0, installed=0, timestamp=0, identity="",
                                              selector=0, floor=0, attested=0, attested_id=""))
            with self.assertRaises(FileExistsError):
                self.ledger(True)
            with self.assertRaises(sqlite3.OperationalError):
                self.ledger()
        for pins, relay, clock in [(public(2)[0], 3, CLOCK), (self.local, 4, CLOCK),
                                   (self.local, 3, CLOCK[::-1])]:
            with self.assertRaisesRegex(ValueError, "commissioning"):
                Ledger(self.path, pins, relay, clock)
        with self.ledger() as db:
            self.assertEqual(db.state()["floor"], 0)

    def test_commissioning_checks(self):
        for keys in (CLOCK[:-1], bytes(32)+CLOCK[32:], CLOCK[:32]*4,
                     self.local[56:88]+CLOCK[32:]):
            with self.assertRaises(ValueError):
                Ledger(self.path, self.local, 3, keys, create=True)
        for local, relay in ((self.local[:-1], 3), (self.local, 1), (self.local, 3.0)):
            with self.assertRaises(ValueError):
                Ledger(self.path, local, relay, CLOCK, create=True)
        keys = self.frames[0][-556:-524]+CLOCK[32:]
        with closing(Ledger(self.path, self.local, 3, keys, create=True)) as db:
            with self.assertRaisesRegex(ValueError, "device keys"):
                db.put(self.frames[0])

    def test_gap_requires_resubmission_after_reboot(self):
        h1, h2, h3, *rest = self.frames
        with self.ledger(True) as db:
            db.put(h1)
            db.put(h3)
            db.advance(30000)
        with self.ledger() as db:
            self.assertEqual((db.state()["target"], db.state()["installed"]), (3, 1))
            db.put(h2)
            db.put(h1)
        with self.ledger() as db:
            self.assertEqual((db.state()["target"], db.state()["installed"]), (3, 2))
            self.assertEqual(db.state()["identity"], identity(h2).hex())
            for f in [h3, *rest, h3]:
                db.put(f)
        with self.ledger() as db:
            self.assertEqual(db.state(), dict(target=8, installed=8, timestamp=20000, selector=1,
                                              identity=identity(rest[-1]).hex(), floor=30000,
                                              attested=0, attested_id=""))

    def test_other_relay_and_policy(self):
        local, frames = public(2, 4)
        with closing(Ledger(self.path, local, 4, CLOCK, create=True)) as db:
            for frame in frames:
                db.put(frame)
            self.assertEqual(db.state()["selector"], 2)

    def test_malformed_duplicate_cannot_change_state(self):
        h1, h2 = self.frames[:2]
        with self.ledger(True) as db:
            with self.assertRaises(ValueError):
                db.put(h2)
            db.put(h1)
            db.put(h2)
            before = db.state()
            invalid = [h2[:-1], h2+b"x", bytearray(h2), public(1, 4)[1][1], public(2)[1][1]]
            for i in (0, 13, 14, 18, 19, 21, 22, 126, 190, 191, 255, 319, -556, -300, -1):
                changed = bytearray(h2)
                changed[i] ^= 1
                invalid.append(bytes(changed))
            for bad in invalid:
                with self.assertRaises(ValueError):
                    db.put(bad)
                self.assertEqual(db.state(), before)

    def test_attestation_is_separate_and_atomic(self):
        key = identity(self.frames[2])
        with self.ledger(True) as db:
            db.put(self.frames[0])
            db.attest(100, 3, key)
            db.attest(101, 3, key)
            db.advance(200)
        with self.ledger() as db:
            before = db.state()
            self.assertEqual((before["target"], before["installed"], before["floor"]), (1, 1, 200))
            self.assertEqual((before["attested"], before["attested_id"]), (3, key.hex()))
            for bad in (True, 200.0, -1, 199, 30001):
                with self.assertRaises(ValueError):
                    db.advance(bad)
            for args in [(199, 4, key), (300, 2, key), (300, 3, key[::-1]), (300, 9, key),
                         (300, 4, bytes(32)), (300, 4, key[:-1]), (30001, 4, key)]:
                with self.assertRaises(ValueError):
                    db.attest(*args)
            self.assertEqual(db.state(), before)
            db.attest(200, 8, identity(self.frames[7]))
            self.assertEqual(db.state()["attested"], 8)

    def test_revalidate_saved_gap(self):
        with self.ledger(True) as db:
            db.put(self.frames[0])
            db.put(self.frames[3])
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE evidence SET frame=? WHERE height=4", (self.frames[2],))
        with self.assertRaises(ValueError):
            self.ledger()
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("DELETE FROM evidence WHERE height=4")
        with self.assertRaises(ValueError):
            self.ledger()

    def test_sticky_signed_conflict(self):
        raw = (EXPERIMENTS/"bootstrap-010/conflict.bin").read_bytes()
        self.local = raw[:312]
        with self.ledger(True) as db:
            db.put(raw[312:1315])
            db.put(raw[1315:2254])
        with self.ledger() as db:
            with self.assertRaisesRegex(ValueError, "conflict"):
                db.put(raw[2254:])
            with self.assertRaisesRegex(ValueError, "conflict"):
                db.state()
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.ledger()

    def test_other_valid_subsets_and_limits(self):
        self.local, frame, h1 = disposable()
        with self.ledger(True) as db:
            db.put(h1)
            for h, t, mask in [(2, 0, 7), (2, 22, 7), (9, 1, 7), (2, 1, 15)]:
                with self.assertRaises(ValueError):
                    db.put(frame(h, t, identity(h1), mask=mask))
            for mask in (7, 11, 13, 14):
                h2 = frame(2, 1, identity(h1), 2, mask)
                db.put(h2)
            db.put(frame(3, 21, identity(h2)))
            self.assertEqual((db.state()["timestamp"], db.state()["selector"]), (21000, 0))

    def test_signed_conflict_across_gaps_and_both_link_directions(self):
        self.local, frame, h1 = disposable()
        h2 = frame(2, 2, identity(h1))
        broken = frame(3, 3, identity(h1))
        equal = frame(4, 2, identity(h1))
        for index, (first, second) in enumerate([(h2, broken), (broken, h2), (equal, h2), (h2, equal)]):
            self.path = self.path.with_name(f"case{index}.db")
            with self.ledger(True) as db:
                db.put(h1)
                db.put(first)
            with self.ledger() as db:
                with self.assertRaisesRegex(ValueError, "conflict"):
                    db.put(second)
            with self.assertRaisesRegex(ValueError, "conflict"):
                self.ledger()


if __name__ == "__main__":
    unittest.main()
