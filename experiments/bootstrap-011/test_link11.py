"""State-store tests on the earlier public conflict fixture and a tiny mock relay."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from issuer11 import provision
from link11 import Reader
from bootstrap import Pins, Port, validate
from link_record import accept
from network import EPOCH, snapshot


class Relay:
    n, ms = 3, 0

    def __init__(self, path, local, initial):
        self.path = path
        p = provision.parse(local)
        self.namespace = p.namespace
        self.port = Port(path, Pins(p.profile, 0, p.start, p.witnesses), provision=True)
        self.core = SimpleNamespace(state=SimpleNamespace())
        self.install(accept(self.port, 3, initial, now=EPOCH, trusted=True, namespace=p.namespace))

    def clock(self):
        return dict(now=EPOCH+self.ms//1000, clock_trusted=True)

    def install(self, bundle):
        head = validate(self.port.pins, bytes.fromhex(bundle["record"]))
        self.core.state.latest = snapshot(head, bundle["registry"], profile=self.port.pins.profile,
                                          namespace=self.namespace)
        return dict(digest=head.identity.hex())


class Frontiers(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        raw = (Path(__file__).resolve().parents[1]/"bootstrap-010"/"conflict.bin").read_bytes()
        self.relay = r = Relay(Path(work.name)/"db", raw[:312], raw[312:1315])
        self.addCleanup(lambda: r.port.close())
        self.left, self.right = raw[1315:2254], raw[2254:]
        self.reader = Reader(r)
        self.assertEqual(self.reader.observe()[0]["code"], "ACTIVE")
        r.ms = 4000

    def test_bad_signature_does_not_close_or_advance(self):
        for frame in (self.left[:100], self.left[:191]+bytes([self.left[191]^1])+self.left[192:],
                      b"", self.left[1:]):
            with self.assertRaises(ValueError):
                self.reader.update(frame)
            self.assertEqual(self.reader.state(), dict(target=1, contiguous=1, installed=1))
            self.assertEqual(self.reader.observe()[0]["code"], "ACTIVE")

    def test_incomplete_then_conflicting_statement(self):
        with self.assertRaisesRegex(ValueError, "support length"):
            self.reader.update(self.left[:-1])
        self.reader.reopen()
        self.assertEqual(self.reader.state(), dict(target=2, contiguous=2, installed=1))
        self.assertIsNone(self.reader.observe()[1])
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.reader.update(self.right)
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.reader.update(self.left)
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.reader.reopen()
        self.assertIsNone(self.reader.observe()[1])

    def test_clock_survives_reopen(self):
        self.reader.update(self.left)
        self.relay.ms = 8500
        self.assertEqual(self.reader.observe()[0]["code"], "EXPIRED")
        self.reader.reopen()
        self.relay.ms = 8499
        self.assertIsNone(self.reader.observe()[1])
        self.relay.ms = 8501
        self.assertEqual(self.reader.observe()[0]["code"], "EXPIRED")

    def test_missing_target(self):
        self.reader.update(self.left)
        self.relay.port.db.execute("DELETE FROM heard WHERE height=2")
        self.relay.port.db.commit()
        self.assertIsNone(self.reader.observe()[1])
        with self.assertRaisesRegex(ValueError, "damaged frontier"):
            self.reader.reopen()

    def test_do_not_reprovision_after_io_error(self):
        self.relay.port.close()
        self.assertIsNone(self.reader.observe()[1])
        with self.assertRaisesRegex(ValueError, "storage fault"):
            self.reader.reopen()
