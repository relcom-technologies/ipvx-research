"""Compare both real receiver paths to fixed INTEROP-008 outcomes."""
from collections import Counter
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import check_client as review
from vectors import vectors, encode


ROOT = Path(__file__).resolve().parent


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = ROOT/"cases.json"
        cls.oracle = review.load(ROOT/"oracle.json", review.EXPECTED)

    def test_pinned_design(self):
        cases, oracle = vectors()
        self.assertEqual(self.cases.read_bytes(), cases)
        self.assertEqual((ROOT/"oracle.json").read_bytes(), oracle)
        self.assertEqual(sha256(cases).hexdigest(), review.REQUEST)
        self.assertEqual(sha256(oracle).hexdigest(), review.EXPECTED)
        rows = self.oracle["answers"]
        self.assertEqual([x["id"] for x in rows], list(range(1, 33)))
        steps = [s for row in rows for s in row["steps"]]
        self.assertEqual(Counter(s["code"] for s in steps), dict(STORE=370, MATCH=52, STOP=34))
        self.assertEqual(sum(s["ack"] is not None for s in steps), 58)
        self.assertEqual(sum(s["digest"] is not None for s in steps), 19)
        for prefix, row in enumerate(rows[1:10]):
            batch = row["steps"][8+prefix:16+prefix]
            self.assertEqual([s["code"] for s in batch], ["MATCH"]*prefix + ["STORE"]*(8-prefix))
            self.assertEqual([s["ack"] for s in batch], [None]*7 + [20480])
        self.assertEqual([s["digest"] for s in rows[10]["steps"][-3:]],
                         [None, None, rows[10]["steps"][-4]["digest"]])
        for row in rows[15:]:
            self.assertEqual([s["code"] for s in row["steps"][-2:]], ["STOP", "STOP"])

    def test_both_file_receivers(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            sources = ["receiver.go", "wire.go", "object.go", "switch.go"]
            for name in sources:
                source = ROOT if name == "receiver.go" else ROOT.parent/"stream-002"
                shutil.copyfile(source/name, directory/name)
            env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOWORK="off")
            for cmd in (["go", "vet", *sources], ["go", "build", "-o", "rx", *sources]):
                subprocess.run(cmd, check=True, cwd=tmp, env=env, timeout=120)
            for args in ([sys.executable, "-I", "-B", ROOT/"receiver.py"], [directory/"rx"]):
                with self.subTest(worker=str(args[-1])):
                    raw = subprocess.check_output([*args, self.cases], cwd=tmp, timeout=20)
                    self.assertEqual(encode(json.loads(raw)), encode(self.oracle))
                    answer = directory/"client-answer.json"
                    answer.write_bytes(raw)
                    result = self.compare(answer, 0)
                    self.assertEqual((result["matched"], result["total"], result["failed"]), (32, 32, []))
                    self.assertFalse(result["independent_implementation_established"])
                    self.assertFalse(result["release_approved"])

    def compare(self, answer, status):
        p = subprocess.run([sys.executable, "-I", "-S", "-B", ROOT/"check_client.py", answer],
                           env={}, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, status, p.stderr)
        if status == 2:
            self.assertEqual(p.stdout, b"")
            self.assertIn(b"Invalid", p.stderr)
            return
        return json.loads(p.stdout)

    def test_finds_premature_reply_and_retry_after_error(self):
        answer = copy.deepcopy(self.oracle)
        rows = answer["answers"]
        for pos in (-3, -2):
            rows[10]["steps"][pos]["ack"] = 23057
        rows[31]["steps"][-1] = rows[0]["steps"][-1]
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/"answer.json"
            file.write_bytes(encode(answer))
            result = self.compare(file, 1)
        self.assertEqual(result["failed"], [11, 32])
        self.assertEqual(result["first_difference"], {"11": 20, "32": 20})
        self.assertEqual(result["matched"], 30)

    def test_invalid_is_distinct_from_mismatch(self):
        raw = encode(self.oracle)
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/"answer.json"
            for bad in [raw.replace(b'"id":1,', b'"id":true,', 1),
                        raw.replace(b'"p":1280', b'"p":1280.0', 1),
                        raw.replace(b'"ack":null', b'"ack":null,"ack":null', 1),
                        raw.replace(b'"f":1280', b'"f":false', 1),
                        raw.replace(review.REQUEST.encode(), b"0"*64),
                        raw.replace(b'"code":"STORE"', b'"code":"OPEN"', 1),
                        raw.replace(b'"id":2,', b'"id":1,', 1),
                        raw + b" "*review.LIMIT, b"\xff", b"["*2000, b"{}"]:
                self.assertNotEqual(bad, raw)
                file.write_bytes(bad)
                self.compare(file, 2)
