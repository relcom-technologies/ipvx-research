"""Exercise bounded local transitions and the standalone two-port reviewer."""
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import unittest

import check_links
from link_kit import Exercise, HERE, HERE8, ROW, audit8


class Links(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.runner = cls.work / "answer"
        for name, output in (("link_answer.c", cls.runner), ("test_links.c", cls.work / "unit")):
            subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                            "link.c", "attempt.c", "../wire-001/ipvx.c", name, "-o", output],
                           cwd=HERE, check=True)
        run = Exercise()
        folder = HERE8/"evidence/single"
        audit8.audit(folder, "single")
        run.project("loss", folder, "single", None, set())
        cls.mark = run.count()
        run.control_cases()
        cls.controls = run.controls
        token = sha256((HERE/"link-exercise.md").read_bytes() + run.payload).digest()
        cls.task = token + run.payload
        cls.answer = token + run.answers

    def test_native_transitions(self):
        subprocess.run([self.work / "unit"], check=True)
        data = subprocess.run([self.runner], input=self.task, capture_output=True, check=True)
        self.assertEqual(data.stdout, self.answer)
        self.assertEqual(len(self.controls), 5)
        end = self.mark
        for control, code in zip(self.controls, (0, 0, 0, 4, 4), strict=True):
            self.assertEqual(control["start"], end)
            end = control["end"]
            pos = 32 + ROW*(end-1)
            self.assertEqual(self.answer[pos], code)
            self.assertEqual(self.answer[pos+1:pos+ROW], self.answer[pos-ROW+1:pos])
        self.assertEqual(32 + end*ROW, len(self.answer))

    def test_framing(self):
        for body in (b"", self.task[:64], self.task[:64]+b"\x02\x00\x00\x00",
                     self.task[:68]+b"\x02\x00\x05\xeb", self.task[:-1], self.task+b"\x00"):
            result = subprocess.run([self.runner], input=body, capture_output=True)
            self.assertEqual(result.returncode, 2)

    def test_reviewer(self):
        for invalid in (self.answer[:-ROW], bytes(32)+self.answer[32:], self.answer+bytes(ROW)):
            with self.assertRaises(ValueError):
                check_links.compare(self.answer, invalid)
        changed = bytearray(self.answer)
        for row in range(12):
            changed[32+row*ROW+200] ^= 1
        result = check_links.compare(self.answer, changed)
        self.assertEqual(result["total"] - result["matched"], 12)
        self.assertEqual(len(result["first_mismatches"]), 10)
        self.assertEqual(result["first_mismatches"][0],
                         dict(row=0, offset=200, field="port1.received"))
        answer = self.work/"response"
        link = self.work/"symlink"
        link.symlink_to(answer)
        answer.write_bytes(self.answer)
        self.assertEqual(check_links.read(answer), self.answer)
        with self.assertRaises(ValueError):
            check_links.read(link)
        answer.write_bytes(self.answer[:-1])
        with self.assertRaises(ValueError):
            check_links.read(answer)
