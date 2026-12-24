"""Reproduce the internal Node.js submission and inspect its completed files."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
REQUEST = "7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1"
ANSWER = "client-answer.json"
IMAGE = "node:22.24.0-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400"


def client_command(directory):
    if os.environ.get("IPVX_TRIAL_CONTAINER") == "1":
        if os.getuid() == 0:
            raise RuntimeError("run the container test as an unprivileged user")
        # Node 22.24 rejects fsync under its permission model. The isolated
        # Linux process needs fsync and write access to this directory only.
        replay = """set -eu
env -i /usr/local/bin/node /input/client.cjs /input/cases.json >/dev/null
for f in files-*/*; do test "$(stat -c %h "$f")" = 1; done
tar -cf - client-answer.json files-*
"""
        return (["docker", "run", "--rm", "--pull=never", "--network=none",
                 "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                 "--pids-limit=64", "--memory=256m", "--cpus=1",
                 "--user", f"{os.getuid()}:{os.getgid()}",
                 "--mount", f"type=bind,src={directory},dst=/input,readonly",
                 "--tmpfs", "/trial:rw,nosuid,nodev,noexec,size=16m,mode=0700,"
                 f"uid={os.getuid()},gid={os.getgid()}",
                 "--workdir=/trial", "--entrypoint=/bin/sh", IMAGE, "-c", replay], None)
    if "IPVX_TRIAL_CONTAINER" in os.environ:
        raise ValueError("unexpected trial mode")
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("Node.js is required for a native trial")
    return ([node, "--permission", "--allow-fs-read=.", "--allow-fs-write=.",
             "client.cjs", "cases.json"], {})


class Trial(unittest.TestCase):
    def read_container_files(self, raw):
        # A macOS volume can show different modes on either side of a
        # bind mount. Inspect the Linux metadata before copying any bytes.
        self.assertLess(len(raw), 1024*1024)
        with tarfile.open(fileobj=BytesIO(raw), mode="r:") as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), 17)
            self.assertEqual(len({m.name for m in members}), 17)
            for entry in members:
                if entry.isdir():
                    self.assertTrue(re.fullmatch(r"files-[A-Za-z0-9]{6}", entry.name))
                    self.assertEqual(entry.mode, 0o700)
                    (self.root/entry.name).mkdir(mode=entry.mode)
                    continue
                self.assertEqual(entry.type, tarfile.REGTYPE)
                self.assertLess(entry.size, 100000)
                if entry.name == ANSWER:
                    self.assertEqual(entry.mode, 0o600)
                else:
                    self.assertTrue(re.fullmatch(r"files-[A-Za-z0-9]{6}/[0-9]{1,2}", entry.name))
                    self.assertEqual(entry.mode, 0o400)
                target = self.root/entry.name
                with target.open("xb") as file:
                    file.write(archive.extractfile(entry).read())
                target.chmod(entry.mode)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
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
        cmd, env = client_command(self.root)
        result = subprocess.run(cmd, cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        if os.environ.get("IPVX_TRIAL_CONTAINER") == "1":
            self.read_container_files(result.stdout)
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
    if sys.argv[1:] == ["--image"]:
        print(IMAGE)
    else:
        unittest.main()
