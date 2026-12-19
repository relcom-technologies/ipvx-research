"""Check public evidence parsing and the two evaluators' comparison contract."""

from pathlib import Path
import struct
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from replay13 import Replay, check_replies
from worker13 import evaluate


PROFILE = b"p" * 32
IDENTITY = b"h" * 32
NONCE = b"n" * 32
REQUEST = b"IQT3" + PROFILE + b"\x03" + NONCE
TEXT = REQUEST.hex()
FRESH = (REQUEST[:-1] + b"m").hex()
OUTPUT = struct.pack(">B32sHH", 8, IDENTITY, 103, 113)
ACCEPT = CompletedProcess([], 0, OUTPUT, b"")
REFUSE = CompletedProcess([], 1, b"", b"REJECT\n")


class ReplayTests(unittest.TestCase):
    def setUp(self):
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.pins = b"".join(k.public_key().public_bytes_raw() for k in keys)
        self.nonces = set()
        self.obs = [(i, 8, IDENTITY, 100, 105) for i in (4, 1, 3)]
        self.replies = []
        for observation in self.obs:
            body = struct.pack(">BB32sHH", *observation)
            message = b"IPvX/BOOTSTRAP-013/time\x00" + REQUEST + body
            self.replies.append((body + keys[observation[0]-1].sign(message)).hex())

    def replay(self):
        return Replay(Path("clock13"), self.pins, PROFILE, 3, self.nonces)

    def test_signed_observations(self):
        check_replies(self.pins, TEXT, self.replies, self.obs)
        check_replies(self.pins, TEXT, self.replies[:2], self.obs[:2])
        bad = self.replies.copy()
        bad[1] = bad[1][:76] + "00" * 64
        for request, replies, obs in (
            (FRESH, self.replies, self.obs),
            (TEXT, bad, self.obs),
            (TEXT, self.replies, self.obs[::-1]),
            (TEXT, self.replies, self.obs[:2]),
            (TEXT, self.replies[:1] * 2, self.obs[:1] * 2),
            (TEXT, self.replies, [self.obs[0], (True, *self.obs[1][1:]), self.obs[2]]),
        ):
            with self.assertRaises(ValueError):
                check_replies(self.pins, request, replies, obs)

    @patch("replay13.subprocess.run", return_value=ACCEPT)
    def test_shared_input(self, run):
        wire = (b"IXT3" + self.pins + REQUEST + bytes.fromhex("00050003006403")
                + bytes.fromhex("".join(self.replies)))
        with patch("replay13.evaluate", wraps=evaluate) as called:
            self.assertEqual(self.replay().round(TEXT, self.replies, 5, 3, 100),
                             (8, IDENTITY, 103, 113))
            called.assert_called_once_with(wire)
            self.assertEqual(run.call_args.kwargs["input"], wire)
        self.assertEqual(self.nonces, {NONCE})

    @patch("replay13.subprocess.run", return_value=REFUSE)
    def test_refusal_consumes_nonce(self, run):
        self.assertIsNone(self.replay().round(TEXT, self.replies[:2], 251, 0, 0))
        self.assertIsNone(self.replay().round(FRESH, self.replies, 0, 0, 0))
        with self.assertRaises(ValueError):
            self.replay().round(TEXT, self.replies, 0, 0, 0)
        self.assertEqual(self.nonces, {NONCE, bytes.fromhex(FRESH)[37:]})
        self.assertEqual(run.call_count, 2)

    @patch("replay13.subprocess.run")
    def test_mismatch(self, run):
        for result, replies in (
            (REFUSE, self.replies), (ACCEPT, self.replies[:2]),
            (CompletedProcess([], 1, b"", b""), self.replies[:2]),
            (CompletedProcess([], 1, b"x", b"REJECT\n"), self.replies[:2]),
            (CompletedProcess([], 0, OUTPUT, b"x"), self.replies),
            (CompletedProcess([], 0, OUTPUT[:-1]+b"x", b""), self.replies),
        ):
            self.nonces.clear()
            run.return_value = result
            with self.assertRaises(ValueError):
                self.replay().round(TEXT, replies, 5, 3, 100)
            self.assertEqual(self.nonces, {NONCE})

    @patch("replay13.subprocess.run")
    def test_bad_evidence(self, run):
        for request, replies, rtt in (
            (TEXT.upper(), self.replies, 0),
            ((REQUEST[:36]+b"\x04"+NONCE).hex(), self.replies, 0),
            ((b"IQT3"+b"x"*32+REQUEST[36:]).hex(), self.replies, 0),
            (TEXT, [self.replies[0].upper()], 0),
            (TEXT, [self.replies[0][:-1]], 0),
            (TEXT, self.replies, False),
            (TEXT, self.replies, 65536),
        ):
            self.nonces.clear()
            with self.assertRaises(ValueError):
                self.replay().round(request, replies, rtt, 0, 0)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
