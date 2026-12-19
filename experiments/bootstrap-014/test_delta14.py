"""IXD4 unit tests on two disposable, locally issued H1 through H3 chains."""
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"bootstrap-012"))
from delta14 import attempt, pack_delta
from issuer12 import Issuer
from relay9 import devices
from notice14 import NoticeReader
from test_link11 import Relay
from bootstrap import Pins, Port
from link_record import accept
from audit7 import EPOCH, ether, provision


def flip(raw, pos):
    copy = bytearray(raw)
    copy[pos] ^= 1
    return bytes(copy)


def hint(frame):
    return sha256(b"IPvX/BOOTSTRAP-014/support\0"+frame[-556:]).digest()


class Fixture(Relay):
    """Use the ordinary 011 test actor with either laboratory relay slot."""

    def __init__(self, path, slot, local, first):
        pins = provision.parse(local)
        self.n, self.path, self.namespace = slot, path, pins.namespace
        self.port = Port(path, Pins(pins.profile, 0, pins.start, pins.witnesses), provision=True)
        self.core = SimpleNamespace(state=SimpleNamespace())
        self.install(accept(self.port, slot, first, now=EPOCH, trusted=True, namespace=pins.namespace))


class Delta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chains = {}
        for source in (1, 2):
            with tempfile.TemporaryDirectory() as home:
                issuer = Issuer(Path(home), devices()[0])
                cls.chains[source] = (issuer.local, issuer.issue(0, 0),
                                      issuer.issue(3, 0), issuer.issue(4, source))

    def reader(self, source=1):
        local, h1, h2, h3 = self.chains[source]
        slot = source+2
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        r = Fixture(Path(tmp.name)/"port", slot, local, h1[slot])
        self.addCleanup(lambda: r.port.close())
        reader = NoticeReader(r, local)
        r.ms = 3000
        reader.update(h2[slot])
        r.ms = 4000
        self.assertEqual(reader.observe()[0]["code"], "ACTIVE")
        return reader, pack_delta(slot, h3[slot]), h2[slot], h3[slot]

    def test_exact_reconstruction_in_both_directions(self):
        for source in (1, 2):
            reader, delta, cached, third = self.reader(source)
            self.assertEqual(len(delta), 412)
            self.assertEqual(delta, ether(source+2)+b"IXD4"+bytes([source])+hint(third)+third[22:383])
            with patch.object(reader, "update", wraps=reader.update) as update:
                self.assertEqual(attempt(reader, delta, cached), third)
                update.assert_called_once_with(third)
            reader.reopen()
            self.assertEqual(reader.state(), dict(target=3, contiguous=3, installed=3))
            self.assertEqual(reader.observe()[0]["code"], "ACTIVE")

    def miss(self, reader, delta, cache, full):
        with patch.object(reader, "update", wraps=reader.update) as update:
            self.assertIsNone(attempt(reader, delta, cache))
            update.assert_not_called()
        reader.reopen()
        self.assertEqual(reader.state(), dict(target=3, contiguous=2, installed=2))
        self.assertIsNone(reader.observe()[1])
        self.assertEqual(reader.update(full), "INSTALLED")
        self.assertEqual(reader.observe()[0]["code"], "ACTIVE")

    def test_empty_stale_and_wrong_cache_require_full_update(self):
        _, h1, second, third = self.chains[1]
        for cache in (None, b"", h1[3], second[4], second[3][:-1], third[3], flip(second[3], 19)):
            reader, delta, _, full = self.reader()
            self.miss(reader, delta, cache, full)

    def test_bad_hints_never_keep_the_old_grant_open(self):
        for selector in (0, 2, 255):
            reader, delta, cache, full = self.reader()
            self.miss(reader, delta[:18]+bytes([selector])+delta[19:], cache, full)
        reader, delta, cache, full = self.reader(2)
        self.miss(reader, flip(delta, 19), cache, full)

    def test_support_digest_is_not_a_trust_anchor(self):
        for offset in (-556, -301, -300, -1):
            reader, delta, cache, full = self.reader()
            corrupted = flip(cache, offset)
            self.miss(reader, delta[:19]+hint(corrupted)+delta[51:], corrupted, full)

    def test_authentication_and_framing_errors(self):
        reader, delta, cache, full = self.reader()
        for frame in (cache, full[:-1], flip(full, 190)):
            with self.assertRaises(ValueError):
                pack_delta(3, frame)
        for bad in (delta[:-1], delta+b"x", flip(delta, 0), flip(delta, 17),
                    flip(delta, 51+168), flip(delta, -1)):
            with self.assertRaises(ValueError):
                attempt(reader, bad, cache)
            self.assertEqual(reader.state(), dict(target=2, contiguous=2, installed=2))
        with self.assertRaisesRegex(ValueError, "signature"):
            attempt(reader, delta, flip(cache, 191))
        self.assertEqual(reader.state(), dict(target=3, contiguous=2, installed=2))
        self.assertIsNone(reader.observe()[1])

    def test_conflict_and_storage_error_are_not_misses(self):
        reader, delta, cache, _ = self.reader()
        reader.relay.core.state.latest = SimpleNamespace(
            checkpoint=SimpleNamespace(number=2, block_hash=bytes(32)))
        with self.assertRaisesRegex(ValueError, "conflict"):
            attempt(reader, delta, cache)
        self.assertIsNone(reader.observe()[1])
        reader, delta, cache, _ = self.reader()
        with patch.object(reader.relay.port, "current", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                attempt(reader, delta, cache)
        self.assertTrue(reader.failed)
        self.assertIsNone(reader.observe()[1])


if __name__ == "__main__":
    unittest.main()
