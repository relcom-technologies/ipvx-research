"""Local wire and lifecycle tests for the disposable time suppliers."""

import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import timesource13
from timesource13 import Sources


PROFILE = b"p" * 32
HEAD = b"h" * 32
REQUEST = b"IQT3" + PROFILE + b"\x03" + b"n" * 32
OTHER = b"IQT3" + PROFILE + b"\x04" + bytes(31) + b"x"
DOMAIN = b"IPvX/BOOTSTRAP-013/time\x00"
VALID = (1, REQUEST, 8, HEAD, 29900, 30000)


class TimeSourceTests(unittest.TestCase):
    def assert_closed(self, processes):
        for process in processes:
            self.assertIsNotNone(process.returncode)
            self.assertTrue(process.stdin.closed)
            self.assertTrue(process.stdout.closed)

    def test_wire_and_lifetime(self):
        sources = Sources(PROFILE)
        with sources as s:
            workers = list(s._processes.values())
            self.assertEqual(len({p.pid for p in workers}), 4)
            self.assertEqual(len(s.keys), 128)
            keys = [s.keys[i:i+32] for i in range(0, 128, 32)]
            self.assertEqual(len(set(keys)), 4)
            for slot, raw in enumerate(keys, 1):
                key = Ed25519PublicKey.from_public_bytes(raw)
                for request, height, low, high in (
                    (REQUEST, 8, 29900, 30000), (OTHER, 1, 0, 0)
                ):
                    reply = s.answer(slot, request, height, HEAD, low, high)
                    self.assertEqual(len(reply), 102)
                    body = struct.pack(">BB32sHH", slot, height, HEAD, low, high)
                    self.assertEqual(reply[:38], body)
                    key.verify(reply[38:], DOMAIN + request + body)
                    with self.assertRaises(InvalidSignature):
                        key.verify(reply[38:], DOMAIN + request[:-1] + b"z" + body)
                    with self.assertRaises(InvalidSignature):
                        wrong = Ed25519PublicKey.from_public_bytes(keys[slot % 4])
                        wrong.verify(reply[38:], DOMAIN + request + body)
            self.assertEqual(workers, list(s._processes.values()))
            with self.assertRaises(RuntimeError):
                with sources:
                    self.fail("nested entry")
        self.assert_closed(workers)
        with self.assertRaises(RuntimeError):
            sources.answer(*VALID)
        with sources as s:
            self.assertTrue(set(keys).isdisjoint(
                s.keys[i:i+32] for i in range(0, 128, 32)))

    def test_bad_arguments(self):
        for bad in (bytes(32), PROFILE[:-1], PROFILE + b"x", bytearray(PROFILE)):
            with self.assertRaises(ValueError):
                Sources(bad)
        with Sources(PROFILE) as s:
            for field, invalid in enumerate((
                (0, 5, True),
                (REQUEST[:-1], REQUEST + b"x", b"XXXX" + REQUEST[4:],
                 REQUEST[:4] + HEAD + REQUEST[36:], REQUEST[:36] + bytes(33),
                 REQUEST[:37] + bytes(32), bytearray(REQUEST)),
                (0, 9, True),
                (bytes(32), HEAD[:-1], HEAD + b"x", bytearray(HEAD)),
                (-1, 29899, 30001, 29900.0),
                (29899, 30001, 30000.0),
            )):
                for value in invalid:
                    args = list(VALID)
                    args[field] = value
                    with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                        s.answer(*args)
            self.assertEqual(len(s.answer(*VALID)), 102)

    def test_worker_rejects_bad_pipe_records(self):
        body = struct.pack(">BB32sHH", 1, 1, HEAD, 0, 0)
        for record in (
            REQUEST + body[:-1],
            b"XXXX" + REQUEST[4:] + body,
            b"IQT3" + HEAD + REQUEST[36:] + body,
            REQUEST[:36] + b"\x02" + REQUEST[37:] + body,
            REQUEST[:37] + bytes(32) + body,
            REQUEST + b"\x02" + body[1:],
            REQUEST + b"\x01\x09" + body[2:],
            REQUEST + body[:2] + bytes(32) + body[34:],
            REQUEST + body[:34] + struct.pack(">HH", 0, 101),
            REQUEST + body[:34] + struct.pack(">HH", 2, 1),
            REQUEST + body[:34] + struct.pack(">HH", 30000, 30001),
        ):
            with self.subTest(record=record):
                result = subprocess.run(
                    [sys.executable, "-I", "-B", timesource13.__file__, "1", PROFILE.hex()],
                    input=record, capture_output=True, timeout=10, env={},
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(len(result.stdout), 32)  # public key only
                self.assertEqual(result.stderr, b"")

    def test_partial_startup(self):
        start = subprocess.Popen
        workers = []

        def partial(*args, **kwargs):
            if len(workers) == 2:
                raise OSError("simulated launch failure")
            workers.append(start(*args, **kwargs))
            return workers[-1]

        with patch.object(subprocess, "Popen", partial), self.assertRaises(OSError):
            with Sources(PROFILE):
                self.fail("partial supplier set")
        self.assertEqual(len(workers), 2)
        self.assert_closed(workers)

    def test_worker_exit(self):
        with Sources(PROFILE) as s:
            workers = list(s._processes.values())
            workers[0].stdin.write(bytes(69 + 38))
            self.assertEqual(workers[0].wait(timeout=5), 1)
            with self.assertRaises(BrokenPipeError):
                s.answer(*VALID)
            self.assert_closed(workers)

    def test_driver_error(self):
        with self.assertRaisesRegex(RuntimeError, "simulation failed"):
            with Sources(PROFILE) as s:
                workers = list(s._processes.values())
                raise RuntimeError("simulation failed")
        self.assert_closed(workers)


if __name__ == "__main__":
    unittest.main()
