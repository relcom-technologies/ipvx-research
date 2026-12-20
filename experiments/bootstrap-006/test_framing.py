"""Cross-process framing checks before any port is commissioned."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from recover import HERE, PORT, command, encode, seed, response


class Framing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        target = cls.root/"portlab"
        subprocess.run(["go", "test", "-c", "-trimpath", "-buildvcs=false", "-tags", "portlab",
                        "-o", target, "."], cwd=HERE.parent/"name-001", timeout=120, check=True,
                       env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0"))
        cls.programs = dict(python=[sys.executable, "-I", "-B", HERE/"recovery_worker.py"],
                            go=[target, "-test.run=^TestRecoveryWorker$"])
        cls.row = json.loads((PORT/"cases.json").read_bytes())["cases"][1]
        cls.raw = encode(command("commission", 0, "", cls.row["commissioned"]))

    def replies(self, name, row, data):
        directory = self.root/(self._testMethodName+"-"+name)
        seed(directory, row)
        p = subprocess.run(self.programs[name], cwd=directory, input=data, capture_output=True,
                           timeout=15, check=True, env=dict(os.environ, IPVX_PORT_HOME=str(directory)))
        return [json.loads(line) for line in p.stdout.splitlines() if line != b"PASS"]

    def test_strict_command_before_valid_commission(self):
        raw = self.raw
        bad = [raw.decode().encode("utf-16be"), raw.decode().encode("utf-32be"),
               b"\xef\xbb\xbf"+raw, raw.replace(b'"seq":0', b'"seq":-0'),
               raw.replace(b'"seq":0', b'"seq":false'), b'{"seq":0,'+raw[1:],
               b" "*8192+raw]
        self.assertTrue(all(entry != raw for entry in bad))
        for name in self.programs:
            with self.subTest(worker=name):
                replies = self.replies(name, self.row, b"".join(bad)+raw)
                self.assertEqual(replies[:-1], [response("NACK")]*len(bad))
                self.assertEqual(replies[-1]["decision"], "INITIAL")

    def test_noncanonical_seed(self):
        row = dict(self.row, local=self.row["local"].upper())
        self.assertNotEqual(row, self.row)
        for name in self.programs:
            with self.subTest(worker=name):
                self.assertEqual(self.replies(name, row, self.raw), [response("STORAGE")])
