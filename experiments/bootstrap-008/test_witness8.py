"""Test the local signing boundary. Real message and vote tests live in test_bodies8."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import witness8 as w


class Decisions(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))/"witness"
        public = w.command(["init", self.home, "1"], b"")
        self.verifier = Ed25519PublicKey.from_public_bytes(public)
        self.local = bytes(56)+public+bytes(224)
        self.base = self.local+bytes(1176)
        self.initial_args = ["initial", self.home, sha256(self.local).hexdigest()]
        self.enterContext(patch.object(w, "messages", side_effect=lambda _, __, s:
                                       (b"initial", None if s is None else bytes([s]))))
        self.enterContext(patch.object(w, "verify_initial", return_value=None))

    def withdraw(self, source):
        option = bytes([source])
        vote = w.command(["withdraw", self.home, str(source), sha256(option).hexdigest()],
                         self.base+bytes(195))
        self.assertEqual(vote[0], 1)
        self.verifier.verify(vote[1:], option)
        return vote

    def test_initial_is_required_and_only_the_matching_pair_can_sign(self):
        with self.assertRaises(ValueError):
            self.withdraw(1)
        with self.assertRaises(ValueError):
            w.command(["initial", self.home, sha256(bytes(312)).hexdigest()], bytes(w.BASE))
        with self.assertRaises(ValueError):
            w.command(self.initial_args, self.base+bytes(1))
        self.assertEqual([x.name for x in self.home.iterdir()], ["seed.bin"])
        vote = w.command(self.initial_args, self.base)
        self.verifier.verify(vote[1:], b"initial")
        self.assertFalse((self.home/"decision.bin").exists())
        self.assertEqual(self.withdraw(1), self.withdraw(1))
        with self.assertRaises(ValueError):
            self.withdraw(2)
        self.assertEqual(w.command(self.initial_args, self.base), vote)

    def test_sync_failure_prevents_return(self):
        with patch("store8.os.fsync", side_effect=OSError("test")):
            with self.assertRaises(OSError):
                w.command(self.initial_args, self.base)
        self.assertFalse((self.home/"initial.bin").exists())

    def test_race_returns_only_one_direction(self):
        w.command(self.initial_args, self.base)

        def compete(n):
            try:
                return self.withdraw(n)
            except ValueError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            votes = list(pool.map(compete, (1, 2)))
        self.assertEqual(votes.count(None), 1)
        self.assertEqual(votes, [compete(n) for n in (1, 2)])

    def test_reject_extra_arguments_and_other_syntax(self):
        for args in (["attest", self.home, "1"], ["initial", self.home, "1", "1"],
                     ["withdraw", self.home, "01", "a"*64], ["init", self.home, "0"]):
            with self.assertRaises(ValueError):
                w.command(args, b"")


if __name__ == "__main__":
    unittest.main()
