"""Check the evidence boundary on real short records, with no lab privileges."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import verify20 as v


class Recorded(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.case = Path(work.name)
        v.unpack(v.HERE/"evidence/1-706561-ackgroup.tar.xz", self.case)
        self.report = self.load("report.json")

    def load(self, name):
        return json.loads((self.case/name).read_bytes())

    def save(self, name, data):
        raw = json.dumps(data).encode()
        (self.case/name).write_bytes(raw)
        if name != "report.json":
            self.report["files"][name] = sha256(raw).hexdigest()
            self.save("report.json", self.report)

    def test_external_case(self):
        v.records(self.case, 1, v.SHORT, "ackgroup")
        for source, mode in ((2, "ackgroup"), (1, "prefix7"), (1, "control")):
            with self.assertRaises(ValueError):
                v.records(self.case, source, v.SHORT, mode)

    def test_accounting(self):
        for key, value in (("loopback", [0, 0, 1, 0]), ("exit_code", False), ("no_ip", 1),
                           ("links_removed", False), ("files", {})):
            self.save("report.json", {**self.report, key: value})
            with self.assertRaises(ValueError):
                v.records(self.case, 1, v.SHORT, "ackgroup")

    def test_full_retry_receipt(self):
        src = self.load("node-1.json")
        primary, retry = src["groups"][1:3]
        self.assertEqual(primary[5:], [0, 0])
        self.assertEqual(primary[1:3], retry[1:3])
        # Preserve the first ACK and the file manifest. The last ACK
        # must independently meet the absolute group deadline.
        retry[6] = primary[3]+2_000_000
        self.save("node-1.json", src)
        _, run, rows = v.records(self.case, 1, v.SHORT, "ackgroup")
        with self.assertRaises(ValueError):
            v.timing(rows, run, 1, v.SHORT, "ackgroup")

    def test_reopened_file(self):
        self.save("run.json", {**self.load("run.json"), "reopened": "0"*64})
        with self.assertRaisesRegex(ValueError, "trial result"):
            v.records(self.case, 1, v.SHORT, "ackgroup")
