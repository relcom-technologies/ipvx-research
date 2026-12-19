"""Exercise the local fixture reader without file processes or captured transfers."""
from io import BytesIO
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local18
import model18
import registry17
import sites


class Readers(unittest.TestCase):
    def setUp(self):
        self.contexts = (b"a"*32, b"b"*32)
        self.view = registry17.state(1, "before")
        self.base = registry17.issue(self.view, 1, self.contexts)
        self.revoked = registry17.issue(registry17.withdrawal(self.view, 1), 1, self.contexts)
        self.row = dict(source=1, base=self.base, withheld=self.revoked)
        self.nodes = sites.expected(1, "final")[1]

    def reader(self, i):
        local = local18.Local(i, self.contexts, self.nodes, self.row, ("c", None))
        self.at(local, 0)
        self.assertEqual(local.consult(True), ("OK", 8_959_680))
        return local

    @staticmethod
    def at(local, us):
        local.reader.tick = local.origin+us*1000
        local.reader.utc = 2*10**18 + (2_040_320+us)*1000-local.index*100 + local.delta

    def test_isolation(self):
        workers = [self.reader(i) for i in range(8)]
        self.assertEqual(len({l.origin for l in workers}), 8)
        self.assertEqual(len({id(l.source.base) for l in workers}), 8)
        workers[4].change("read-data")
        for worker in workers:
            self.at(worker, 8_600_000)
            self.assertEqual(worker.consult(True), ("STATE_UNAVAILABLE", 0)
                             if worker.index == 4 else ("OK", 8_959_680))
        workers[4].source.unavailable = False
        self.assertEqual(workers[4].consult(True), ("STATE_UNAVAILABLE", 0))

    def test_read_lifetime_and_rounding(self):
        for mode, result in [("steady", ("OK", 8_959_680)), ("last", ("OK", 8_600_001)),
                             ("fraction", ("STATE_STALE", 0)), ("stale", ("STATE_STALE", 0)),
                             ("drift", ("TIME_UNTRUSTED", 0)), ("notice-data", ("POLICY_DENIED", 0))]:
            with self.subTest(mode=mode):
                local = self.reader(4)
                local.change(mode)
                self.at(local, 8_600_000)
                self.assertEqual(local.consult(True), result)
                if mode == "fraction":
                    _, end = local.reader.current_window(clock_trusted=True)
                    self.assertEqual(end-local.reader.tick, 999)
                if mode == "last":
                    local.delta = 0
                    self.at(local, 8_600_001)
                    self.assertEqual(local.consult(True), ("STATE_STALE", 0))

    def test_bad_revision_signature_and_context(self):
        wrong = registry17.issue(registry17.withdrawal(self.view, 1), 1, self.contexts[::-1])
        broken = self.revoked[:-2]+f"{int(self.revoked[-2:],16)^1:02x}"
        for forged in (self.base, broken, wrong):
            local = self.reader(3)
            self.at(local, 8_600_000)
            local.source.notice = forged
            code = "AUTH_FAILED" if forged == broken else "STATE_UNAVAILABLE"
            self.assertEqual(local.consult(True), (code, 0))
            self.row.update(logs=[], reads=[])
            reply = model18.ANSWER.pack(b"IXA1", 5, 4, 0, 0, 0, model18.ZERO)
            local.child = SimpleNamespace(stdin=BytesIO(), stdout=BytesIO(reply))
            self.assertFalse(local.submit(model18.OBSERVE, 8_600_000, refresh=True))
            self.assertEqual(local.child.stdin.getvalue()[5], 1)
            self.assertTrue(local.closed)

    def test_output_bytes_and_fixed_tokens(self):
        local = self.reader(0)
        local.pending = (b"x"*170, b"z"*32)
        with self.assertRaisesRegex(ValueError, "queued bytes changed"):
            local.release(10)
        with self.assertRaisesRegex(ValueError, "queue occupied"):
            local.stage(b"x"*170)


if __name__ == "__main__":
    unittest.main()
