"""Only short files in automated tests. No network or raw link capabilities."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import transfer as t


EVIDENCE = Path(__file__).resolve().parent / "evidence"


def report(row):
    return (json.dumps(row, sort_keys=True) + "\n").encode()


class RecordedExchange(unittest.TestCase):
    def test_long_records_against_predeclared_cases(self):
        digest = "1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f"
        common = dict(total=10**9, seed=bytes(range(16)).hex(), sha256=digest,
                      post_close_sha256=digest, delivered_acks=97657)
        prefix = dict(common, sender="python", receiver="go", fault="prefix7",
                      first=499998720, frontier_at_loss=500007680, matched_chunks=7,
                      matched_bytes=8960, emitted_acks=97657, lost_acks=0, digest_acks=1)
        final = dict(common, sender="go", receiver="python", fault="final",
                     first=999997440, frontier_at_loss=10**9, matched_chunks=2,
                     matched_bytes=2560, emitted_acks=97658, lost_acks=1, digest_acks=2)
        for row in (prefix, final):
            name = f"1000000000-{row['sender']}-{row['fault']}.json"
            self.assertEqual((EVIDENCE/name).read_bytes(), report(row))


class Transfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.go = t.build(Path(temp.name))

    def test_both_directions_and_losses(self):
        for sender in ("go", "python"):
            for fault in ("prefix7", "final"):
                with self.subTest(sender=sender, fault=fault):
                    result = t.trial(self.go, sender, fault)
                    name = f"40961-{sender}-{fault}.json"
                    self.assertEqual((EVIDENCE/name).read_bytes(), report(result))
                    self.assertNotEqual(result["sender"], result["receiver"])
                    self.assertEqual(result["total"], 40961)
                    self.assertEqual(result["sha256"],
                                     "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e")
                    self.assertEqual(result["sha256"], result["post_close_sha256"])
                    observed = tuple(result[k] for k in (
                        "first", "frontier_at_loss", "matched_chunks", "matched_bytes",
                        "emitted_acks", "lost_acks", "delivered_acks", "digest_acks"))
                    expected = ((20480, 29440, 7, 8960, 5, 0, 5, 1) if fault == "prefix7"
                                else (40960, 40961, 1, 1, 6, 1, 5, 2))
                    self.assertEqual(observed, expected)

    def test_different_input_same_receivers(self):
        seed = bytes(reversed(t.SEED))
        a = t.trial(self.go, "go", "prefix7", seed=seed)
        b = t.trial(self.go, "python", "final", seed=seed)
        self.assertEqual(a["post_close_sha256"], b["post_close_sha256"])
        self.assertEqual(a["sha256"],
                         "0c3eaa5ffd3db8a94de2a93b3823d5ee5b5a311fdfad8b223a8bd56fbe208b99")

    def test_senders_reject_false_acks_and_second_timeout(self):
        def ack(offset):
            return struct.pack(">BI", 1, offset)

        before_last = b"".join(ack(end) for end in range(10240, 40961, 10240))
        for sender in ("go", "python"):
            cmd = [*t.command(sender, self.go), "send", "40961", t.SEED.hex()]
            for replies, expected_bytes in (
                    (ack(1), 10240+7), (b"\x00\x00", 2*(10240+7)),
                    (before_last + ack(40961) + bytes(32), 40961+5*7)):
                with self.subTest(sender=sender, replies=len(replies)):
                    proc = subprocess.run(cmd, input=replies, capture_output=True, timeout=10)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(len(proc.stdout), 36 + expected_bytes)

    def test_incorrect_file_never_gets_a_final_ack(self):
        opening = struct.pack(">I32s", 1, sha256(b"a").digest())
        wire = opening + t.HEADER.pack(0, 0, 1) + b"b"
        for receiver in ("go", "python"):
            with self.subTest(receiver=receiver), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/"received"
                cmd = [*t.command(receiver, self.go), "receive", path]
                proc = subprocess.run(cmd, input=wire, capture_output=True, timeout=10)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, b"")
                self.assertEqual(path.read_bytes(), b"b")
