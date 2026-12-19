from dataclasses import replace
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bootstrap import BODY, DOMAIN, Pins, Port, digest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "name-001"))
from names import Anchor, verify
from vectors import FIRST, NAME, OWNER, PROFILE, REGISTRY, TOKEN, prove


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        for target in ("socket.socket", "socket.getaddrinfo", "socket.create_connection"):
            self.enterContext(patch(target, side_effect=AssertionError("network forbidden")))
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "saved.db"
        self.keys = [Ed25519PrivateKey.from_private_bytes(digest(b"public test "+bytes([i]))) for i in range(4)]
        self.pins = Pins(PROFILE, 7, digest(b"anchor"), tuple(k.public_key().public_bytes_raw() for k in self.keys))
        self.port = Port(self.path, self.pins, provision=True)
        self.addCleanup(self.port.close)
        self.root, self.proof = prove({NAME: FIRST}, NAME)
        self.table = TOKEN + OWNER + (1).to_bytes(8, "big") + bytes([1])

    def packet(self, height=8, when=2000, prior=None, mask=7, root=None, profile=PROFILE):
        body = BODY.pack(b"IXB1", profile, height, when, prior or self.pins.start,
                         digest(self.table), REGISTRY, root or self.root)
        signatures = b"".join(k.sign(DOMAIN+body) for i,k in enumerate(self.keys) if mask & (1 << i))
        return body + bytes([mask]) + signatures

    def receive(self, raw):
        return self.port.receive(raw, now=2000, trusted=True)

    def test_cold_advance_restart_resolve_and_reject_rollback(self):
        with self.assertRaisesRegex(ValueError, "no state"):
            self.port.current(now=2000, trusted=True)
        first = self.receive(self.packet())
        self.assertEqual(self.receive(self.packet(mask=14)), first)
        second = self.receive(self.packet(9, prior=first.identity))
        self.port.close()
        self.port = Port(self.path, self.pins)
        self.addCleanup(self.port.close)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.receive(self.packet())
        current = self.port.current(now=2001, trusted=True)
        self.assertEqual(current, second)
        self.assertEqual(digest(self.table), current.state)
        self.assertNotEqual(digest(self.table[:-1]+b"\x00"), current.state)
        node = {self.table[:32]: (self.table[32:52], int.from_bytes(self.table[52:60], "big"),
                                self.table[60] == 1)}
        anchor = Anchor(self.pins.profile, current.registry, current.root, current.timestamp)
        self.assertEqual(verify(anchor, NAME, self.proof, node, now=2001, trusted=True), ("FOUND", FIRST))

    def test_bad_witnesses_cannot_freeze_or_advance(self):
        correct = self.packet()
        for bad in (self.packet(mask=3), self.packet(mask=31), self.packet(profile=bytes(32)),
                    correct[:-1], correct+b"x", correct[:-64]+correct[-128:-64],
                    self.packet(height=10), self.packet(when=2006), self.packet(when=199)):
            with self.assertRaises(ValueError):
                self.receive(bad)
        self.assertEqual(self.receive(correct).height, 8)

    def test_conflict_persists(self):
        self.receive(self.packet())
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.receive(self.packet(root=digest(b"contradiction")))
        self.port.close()
        with self.assertRaisesRegex(ValueError, "conflict"):
            Port(self.path, self.pins)

    def test_fork_at_next_height(self):
        self.receive(self.packet())
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.receive(self.packet(9))
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.port.current(now=2001, trusted=True)

    def test_clock_and_storage(self):
        self.receive(self.packet())
        self.assertEqual(self.port.current(now=3800, trusted=True).height, 8)
        for t, trust in ((3801, True), (2001, False), (1994, True)):
            with self.assertRaises(ValueError):
                self.port.current(now=t, trusted=trust)
        with self.assertRaises(FileExistsError):
            Port(self.path, self.pins, provision=True)
        with self.assertRaises(sqlite3.OperationalError):
            Port(self.path.with_name("missing.db"), self.pins)
        with self.assertRaisesRegex(ValueError, "pins"):
            Port(self.path, replace(self.pins, start=digest(b"replacement")))
        with self.assertRaisesRegex(ValueError, "pins"):
            Port(self.path, replace(self.pins, keys=(self.pins.keys[0],)*4))
