"""IXQ5 interoperability and local request budget tests."""
from collections import Counter
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cases15 import cases
from query15 import INTERVAL, Pending, Source, request
from verify15 import read_request


class Requests(unittest.TestCase):
    def test_examples(self):
        counts = Counter()
        for raw, expected in cases():
            if expected is None:
                with self.assertRaises(ValueError):
                    read_request(raw)
            else:
                self.assertEqual(read_request(raw), expected)
            counts[expected] += 1
        self.assertEqual(counts, {None: 24, b"\1": 8, b"\2": 8, b"\3": 8})

    def test_signing(self):
        for r in (3, 4):
            signer = Ed25519PrivateKey.generate()
            identity = bytes([r])*32
            prefix = bytes([r])+signer.public_key().public_bytes_raw()+identity
            for n in (1, 2, 3):
                raw = request(r, identity, n, signer)
                self.assertEqual(read_request(prefix+raw), bytes([n]))
            for n in (0, 4, True):
                with self.assertRaises(ValueError):
                    request(r, identity, n, signer)

    def setUp(self):
        self.target = b"x"*32
        self.reader = Mock()
        self.reader._time.return_value = (2000000004, 3, self.target)
        self.reader.state.return_value = dict(target=3, contiguous=2, installed=2)
        self.reader.observe.return_value = (dict(code="UNAVAILABLE"), None)
        self.path = SimpleNamespace(actors={3: (Ed25519PrivateKey.generate(),)}, r=3, tick=Mock(),
                                    elapsed=Mock(return_value=100), reader=self.reader)

    def test_limited_retries(self):
        work, out = Pending(self.path), []
        for i in range(3):
            self.path.elapsed.return_value = 100+INTERVAL*i
            work.send(self.path, out.append)
            with self.assertRaisesRegex(ValueError, "retry not due"):
                work.send(self.path, out.append)
        self.assertIsNone(work.next_ns)
        self.assertEqual([x[18] for x in out], [1, 2, 3])
        self.assertEqual(len(work.queries), 3)
        self.assertFalse(work.installed)

    def test_superseded_or_open(self):
        work = Pending(self.path)
        self.reader._time.return_value = (2000000005, 3, b"y"*32)
        with self.assertRaisesRegex(ValueError, "changed target"):
            work.send(self.path, self.fail)
        self.reader.observe.return_value = (dict(code="ACTIVE"), None)
        with self.assertRaisesRegex(ValueError, "no unresolved"):
            Pending(self.path)

    def test_no_install_before_request(self):
        with self.assertRaisesRegex(ValueError, "unsolicited"):
            Pending(self.path).install(self.path, b"")


class Provider(unittest.TestCase):
    def setUp(self):
        h = Path(__file__).resolve().parent.parent/"bootstrap-014"/"evidence"/"chain-1.json"
        doc = json.loads(h.read_bytes())
        self.full = bytes.fromhex(doc["updates"][2][0])
        self.key = self.full[511:543]
        self.local = bytes.fromhex(doc["local"])
        self.provider = Source("unused", self.local, 3, self.key, self.full)

    def test_local_relay_binding(self):
        with self.assertRaisesRegex(ValueError, "unbound relay"):
            Source("unused", self.local, 3, self.full[383:415], self.full)
        with self.assertRaisesRegex(ValueError, "unbound relay"):
            Source("unused", self.local, 3, self.key,
                   self.full[:544]+bytes([self.full[544]^1])+self.full[545:])

    @patch("query15.subprocess.run")
    def test_increasing_budget_with_lost_first(self, run):
        for n, ok in ((2, True), (2, False), (1, False), (3, True), (3, False)):
            run.return_value = SimpleNamespace(returncode=0, stdout=bytes([n]), stderr=b"")
            raw = bytes(18)+bytes([n])+bytes(96)
            self.assertEqual(self.provider.answer(raw), self.full if ok else None)
            self.assertEqual(run.call_args.kwargs["input"], self.provider.prefix+raw)
        self.assertEqual(self.provider.last, 3)

    @patch("query15.subprocess.run")
    def test_failures_do_not_spend_a_slot(self, run):
        run.return_value = SimpleNamespace(returncode=1, stdout=b"", stderr=b"REJECT\n")
        self.assertIsNone(self.provider.answer(bytes(115)))
        run.return_value = SimpleNamespace(returncode=0, stdout=b"1", stderr=b"")
        with self.assertRaisesRegex(ValueError, "checker"):
            self.provider.answer(bytes(115))
        self.assertEqual(self.provider.last, 0)

    @unittest.skipUnless(os.environ.get("QUERY15"), "use a local Go verifier")
    def test_wrong_signer_and_no_response(self):
        p = self.provider
        p.binary = os.environ["QUERY15"]
        raw = request(3, p.prefix[33:], 1, Ed25519PrivateKey.generate())
        self.assertIsNone(p.answer(raw))
        self.assertEqual(p.last, 0)
