"""Shared setup for isolated framed port tests."""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import tempfile
import unittest

from exercise import Pair, bounded, build


class PortTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.tools = build(Path(temp.name))

    @contextmanager
    def pair(self, source, label=None, wrong_digest=False, *, receive7=False):
        with tempfile.TemporaryDirectory() as work, bounded(), ExitStack() as children:
            yield Pair(self.tools, work, source, os.urandom(16) if label is None else label,
                       children, wrong_digest, receive7=receive7)

    def stop(self, worker, **fields):
        self.assertEqual(worker.request(**fields), {"error": "STOP"})
        self.assertNotEqual(worker.process.wait(timeout=5), 0)
        self.assertEqual(worker.process.stdout.read(), b"")

    def advance(self, pair, count):
        self.assertIn(count, range(5))
        for i in range(1, count+1):
            at = i*1000
            frames = pair.send(0, at)
            batch = pair.deliver(0, at, frames)
            ack = pair.route(0, 1, at+1, batch["ack"])
            self.assertEqual(pair.tx.request(op="ack", lane=0, now=at+1, frame=ack),
                             {"end": i*10240, "digest": ""})
