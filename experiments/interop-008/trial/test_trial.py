"""Reproduce the internal Node.js submission and inspect its completed files."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
REQUEST = "7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1"
ANSWER = "client-answer.json"


class Trial(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.node = shutil.which("node")
        self.assertIsNotNone(self.node, "Node.js 22 is required")
        hashes = {name: digest for digest, name in
                  (line.split() for line in (HERE/"first.sha256").read_text().splitlines())}
        self.assertEqual(set(hashes), {"client.cjs", ANSWER})
        raw = (HERE.parent/"cases.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), REQUEST)
        self.inputs = json.loads(raw)
        (self.root/"cases.json").write_bytes(raw)
        program = (HERE/"client.cjs").read_bytes()
        self.assertEqual(sha256(program).hexdigest(), hashes["client.cjs"])
        (self.root/"client.cjs").write_bytes(program)
        # Only the reviewed, pinned implementation and input enter the working directory.
        cmd = [self.node, "--permission", "--allow-fs-read=.", "--allow-fs-write=.",
               "client.cjs", "cases.json"]
        result = subprocess.run(cmd, cwd=self.root, env={}, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(list(self.root.glob("files-*"))), 1)
        self.files, = self.root.glob("files-*")
        self.assertEqual({p.name for p in self.root.iterdir()},
                         {"cases.json", "client.cjs", ANSWER, self.files.name})
        self.answer = self.root/ANSWER
        self.assertTrue(stat.S_ISREG(self.answer.lstat().st_mode))
        repeat = self.answer.read_bytes()
        self.assertEqual(sha256(repeat).hexdigest(), hashes[ANSWER])
        self.assertEqual(repeat, (HERE/ANSWER).read_bytes())

    def check_files(self):
        directory = self.files.lstat()
        self.assertTrue(stat.S_ISDIR(directory.st_mode))
        self.assertEqual(stat.S_IMODE(directory.st_mode), 0o700)
        # The published plan fixes successes at 1–15 regardless of the answer.
        self.assertEqual({p.name for p in self.files.iterdir()}, {str(i) for i in range(1, 16)})
        chunks = [bytes.fromhex(c) for c in self.inputs["chunks"]]
        total = 0
        for case in self.inputs["cases"][:15]:
            path = self.files/str(case["id"])
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual((info.st_nlink, stat.S_IMODE(info.st_mode), info.st_size),
                             (1, 0o400, case["total"]))
            data = path.read_bytes()
            self.assertEqual(sha256(data).hexdigest(), case["sha256"])
            for record in case["records"]:
                start = record["offset"]
                expected = chunks[record["chunk"]]
                self.assertEqual(data[start:start+len(expected)], expected)
            total += len(data)
        self.assertEqual(total, 309982)

    def test_first_submission_and_retained_files(self):
        self.check_files()
        # The reviewer runs only after the client exits and the first answer matches.
        cmd = [sys.executable, "-I", "-S", "-B", HERE.parent/"check_client.py", self.answer]
        result = subprocess.run(cmd, cwd=self.root, env={}, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), dict(total=32, matched=32, failed=[],
                         first_difference={}, independent_implementation_established=False,
                         release_approved=False))
        # Case 30 emitted its first final ACK before a conflicting retransmission.
        answer = json.loads(self.answer.read_bytes())["answers"][29]
        case = self.inputs["cases"][29]
        self.assertEqual((case["id"], answer["id"]), (30, 30))
        before, conflict, retry = answer["steps"][-3:]
        self.assertEqual((before["ack"], before["digest"]), (case["total"], case["sha256"]))
        self.assertEqual((conflict["code"], retry["code"]), ("STOP", "STOP"))
        self.assertFalse(os.path.lexists(self.files/"30"))

    def test_disk_checks_detect_changes_with_identical_answer(self):
        self.check_files()
        obj = self.files/"1"
        # Change only the disposable replay's file system after client exit.
        (self.files/"30").touch()
        with self.assertRaises(AssertionError):
            self.check_files()
        (self.files/"30").unlink()
        os.link(obj, self.root/"extra-link")
        with self.assertRaises(AssertionError):
            self.check_files()
        (self.root/"extra-link").unlink()
        obj.chmod(0o600)
        with self.assertRaises(AssertionError):
            self.check_files()
        data = obj.read_bytes()
        obj.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        obj.chmod(0o400)
        with self.assertRaises(AssertionError):
            self.check_files()
        self.assertEqual(self.answer.read_bytes(), (HERE/ANSWER).read_bytes())


if __name__ == "__main__":
    unittest.main()
