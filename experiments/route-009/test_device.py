"""Check reproducible device exercises, full-width state and decoder integration."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

from device_kit import HERE, build, shared
from profile8 import HERE8, MODES, PROFILE
from bcp.wire import decode_ethernet
from runners.bcp02.pcap import frames


class Device(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        flags = ["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic"]
        for program, sources in (("answer", ["answer.c"]),
                                 ("frames", ["test_frames.c", "../wire-001/ipvx.c"])):
            subprocess.run(flags + ["attempt.c", *sources, "-o", cls.work / program],
                           cwd=HERE, check=True)
        cls.archives = build()
        cls.task, cls.review = map(cls.unpack, cls.archives)

    @staticmethod
    def unpack(blob):
        with ZipFile(BytesIO(blob)) as archive:
            files = {path: archive.read(path) for path in archive.namelist()}
            if len(files) != len(archive.namelist()) or files.pop("SHA256SUMS.txt") != shared.manifest(files):
                raise ValueError("device inventory")
        return files

    def test_public_inputs(self):
        self.assertEqual(self.archives, build())
        measured = json.loads((HERE / "device-results.json").read_bytes())
        for archive, key in zip(self.archives, ("exercise_zip_sha256", "review_zip_sha256"), strict=True):
            self.assertEqual(sha256(archive).hexdigest(), measured[key])
        self.assertEqual(sha256(self.review["expected.bin"]).hexdigest(), measured["host_answer_sha256"])
        self.assertEqual(set(self.task), {"START.md", "task.bin", "answer-template.bin"})
        self.assertEqual(set(self.review), {"START.md", "check.py", "expected.bin", "sources.json"})
        task = self.task["task.bin"]
        header, steps = task[:32], task[32:]
        self.assertEqual(header, sha256(self.task["START.md"] + steps).digest())
        self.assertEqual(len(steps) % 35, 0)
        self.assertEqual(Counter(steps[::35]), {0: 224, 1: 777, 2: 1103, 3: 558})
        self.assertEqual(self.task["answer-template.bin"], header + b"\xff" * (len(steps) // 35 * 133))
        index = json.loads(self.review["sources.json"])
        self.assertEqual(header.hex(), index["exercise"])
        pos = 39  # Five resets, 27 published steps and seven width/reset operations.
        for mode, source in zip(MODES, index["sources"], strict=True):
            self.assertEqual((mode, pos), (source["mode"], source["start"]))
            report = HERE8 / "evidence" / mode / "report.json"
            self.assertEqual(sha256(report.read_bytes()).hexdigest(), source["report_sha256"])
            pos = source["end"]
        self.assertEqual(pos * 35, len(steps))

    def test_host_answer_and_review(self):
        answer = subprocess.run([self.work / "answer"], input=self.task["task.bin"],
                                capture_output=True, check=True).stdout
        self.assertEqual(answer, self.review["expected.bin"])
        for name in ("check.py", "expected.bin"):
            (self.work / name).write_bytes(self.review[name])

        def check(data, code):
            path = self.work / "response.bin"
            path.write_bytes(data)
            result = subprocess.run([sys.executable, "-I", "-S", "-B", "check.py", path],
                                    cwd=self.work, capture_output=True)
            self.assertEqual(result.returncode, code, result.stderr)
            if code != 2:
                return json.loads(result.stdout)

        self.assertEqual(check(answer, 0)["matched"], 2662)
        for offset in (32, 32 + 132):
            changed = bytearray(answer)
            changed[offset] ^= 1
            self.assertEqual(check(changed, 1)["first_mismatches"], [0])
        check(self.task["answer-template.bin"], 1)
        check(answer[:-1], 2)
        check(answer + bytes(133), 2)
        check(bytes(32) + answer[32:], 2)

    def test_wire_bindings(self):
        # A recorded CONFIRM can be omitted from protocol input at a peer.
        # This test checks only the actual bytes of complete transmissions.
        packets = bytearray(PROFILE)
        expected = bytearray()
        for mode in MODES:
            hellos, challenges = {}, {}
            with (HERE8 / "evidence" / mode / "frames.pcap").open("rb") as source:
                for _, raw in frames(source):
                    if raw[20] not in (1, 2, 3):
                        continue
                    _, _, frame = decode_ethernet(raw, PROFILE)
                    f = frame.fields
                    if frame.kind == 1:
                        hellos[f["node"], f["nonce"]] = raw
                    elif frame.kind == 2:
                        challenges[f["session"]] = raw
                    else:
                        packets.extend(hellos[f["initiator"], f["initiator_nonce"]])
                        packets.extend(challenges[f["session"]])
                        packets.extend(raw)
                        expected.extend(f["session"])
        self.assertEqual(len(expected), 275 * 32)
        reply = subprocess.run([self.work / "frames"], input=packets,
                               capture_output=True, check=True)
        self.assertEqual(reply.stdout, expected)
