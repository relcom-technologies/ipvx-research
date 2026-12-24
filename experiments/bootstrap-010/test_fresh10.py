"""Exercise the actual port with signed BOOTSTRAP-009 public updates."""
from pathlib import Path
import tempfile
import unittest

from fresh10 import EPOCH, Guard
from test_cache10 import inputs
from cache10 import parse, Pins, Port, accept


class Freshness(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        local, self.first, self.next, _ = inputs(1, 3)
        p = parse(local)
        self.namespace = p.namespace
        self.port = Port(Path(work.name)/"db", Pins(p.profile, 0, p.start, p.witnesses),
                         provision=True)
        self.addCleanup(self.port.close)
        self.guard = Guard()
        self.view = None

    def apply(self, frame, ms):
        now = EPOCH + ms//1000
        accept(self.port, 3, frame, now=now, trusted=True, namespace=self.namespace)
        self.view = self.port.current(now=now, trusted=True).identity

    def check(self, ms, code, trusted=True, now=None):
        row, key = self.guard.observe(self.port, EPOCH + ms//1000 if now is None else now,
                                      ms, trusted=trusted, installed=self.view)
        self.assertEqual(row["code"], code)
        if code == "ACTIVE":
            self.assertEqual((row["head"], key), (self.view.hex(), self.view))
        else:
            self.assertIsNone(key)

    def test_expiry_even_without_withdrawal(self):
        self.check(0, "UNAVAILABLE")
        self.apply(self.first, 0)
        self.check(0, "ACTIVE")
        self.apply(self.first, 4499)
        self.check(4499, "ACTIVE")
        self.check(4500, "EXPIRED")
        self.apply(self.first, 4600)
        self.check(4600, "EXPIRED")
        self.check(4499, "UNAVAILABLE")
        self.guard = Guard()
        self.check(4600, "EXPIRED")

    def test_repair_and_new_deadline(self):
        self.apply(self.first, 0)
        with self.assertRaisesRegex(ValueError, "support length"):
            self.apply(self.next[:-1], 4000)
        self.check(4000, "UNAVAILABLE")
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.apply(self.first, 4000)
        self.check(4499, "UNAVAILABLE")
        self.apply(self.next, 4750)
        self.check(4750, "ACTIVE")
        self.apply(self.next, 8499)
        self.check(8499, "ACTIVE")
        self.check(8500, "EXPIRED")
        self.apply(self.next, 8500)
        self.check(8501, "EXPIRED")

    def test_clock_and_storage(self):
        self.apply(self.first, 0)
        self.apply(self.next, 3000)
        self.check(3999, "UNAVAILABLE")
        self.check(4000, "ACTIVE")
        self.check(4000, "UNAVAILABLE", trusted=False)
        self.check(4000, "UNAVAILABLE", trusted=1)
        self.check(4000, "UNAVAILABLE", now=EPOCH+3)
        self.check(4000, "UNAVAILABLE", now=float(EPOCH+4))
        for value in (True, -1, 3999, 4000.0, float("nan")):
            self.check(value, "UNAVAILABLE", now=EPOCH+4)
        self.check(4001, "ACTIVE")
        self.port.close()
        self.check(4002, "UNAVAILABLE")
