from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZIP_STORED

import export_inputs as inputs
import export_reviewer as reviewer
from kit import ROOT, encode, materials


REVISION = "a"*40
COMMANDS = (
    ("kit.py check", "answer.json", 91),
    ("check_boot.py", "boot-answer.json", 48),
    ("check_link.py", "link-answer.json", 96),
    ("check_port.py", "port-answer.json", 40),
    ("check_recovery.py", "recovery-answer.json", 24),
    ("check_manual.py", "extra-answer.json", 96),
    ("check_transit.py", "transit-answer.json", 198),
    ("check_client.py", "client-answer.json", 32),
    ("check_sender.py", "sender-answer.json", 50),
)


def read(name):
    return (ROOT/name).read_bytes()


def reference(index):
    filename = "expected.json" if index == 9 else "oracle.json"
    return f"experiments/interop-{index:03}/{filename}"


class Reviewer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        request, expected = materials()
        cls.first = dict(request_sha256=inputs.DIGEST, answers=expected)
        cls.handout = inputs.package(REVISION, read, encode(request))
        cls.review = reviewer.package(REVISION, read)

    def test_exact_inventory_and_handout_binding(self):
        self.assertEqual(self.review, reviewer.package(REVISION, read))
        with ZipFile(BytesIO(self.review)) as z, ZipFile(BytesIO(self.handout)) as h:
            info = json.loads(z.read("review.json"))
            digest = sha256(self.handout).hexdigest()
            self.assertEqual((info["schema"], info["revision"], info["inputs_sha256"]),
                             (1, REVISION, digest))
            self.assertIn(digest.encode(), z.read("START.md"))
            self.assertIn(REVISION.encode(), z.read("START.md"))
            self.assertNotIn(b"{{", z.read("START.md"))
            self.assertFalse(any(p.endswith((".py", "/expected.json")) or "oracle" in p for p in h.namelist()))
            paths = {"docs/proposals/bcp-0.2/vectors.json", "docs/proposals/bcp-0.2/fixture-context.json",
                     "experiments/name-001/vectors.json", "bcp/evidence/offline-checks.json"}
            checks = {}
            for index, (command, _, count) in enumerate(COMMANDS, 1):
                folder = f"experiments/interop-{index:03}/"
                paths.add(folder+command.split()[0])
                if index > 1:
                    paths.update({folder+"cases.json", reference(index)})
                raw = h.read("request.json" if index == 1 else folder+"cases.json")
                checks[f"INTEROP-{index:03}"] = dict(cases=count, sha256=sha256(raw).hexdigest())
            self.assertEqual(info["comparisons"], checks)
            self.assertEqual(sum(row["cases"] for row in checks.values()), 675)
            for path in paths:
                self.assertEqual(z.read(path), read(path))
            paths.update({"review.json", "START.md"})
            manifest = "".join(f"{sha256(z.read(p)).hexdigest()}  {p}\n" for p in sorted(paths))
            self.assertEqual(z.read("SHA256SUMS.txt").decode(), manifest)
            self.assertEqual(z.namelist(), sorted(paths | {"SHA256SUMS.txt"}))
            self.assertTrue(all(i.compress_type == ZIP_STORED for i in z.infolist()))

    def test_one_commit_including_generated_request(self):
        def git(command, option, argument):
            if command == "rev-parse":
                return REVISION.encode()
            self.assertEqual((command, option), ("cat-file", "blob"))
            revision, name = argument.split(":")
            self.assertEqual(revision, REVISION)
            with (ROOT/name).open("rb") as stream:
                return stream.read()

        original = Path.read_bytes

        def local(path):
            # Only the programs may be checked against the working directory.
            self.assertIn(path.name, {"export_inputs.py", "kit.py", "export_reviewer.py"})
            return original(path)

        with patch.object(inputs, "git", git), patch.object(Path, "read_bytes", local):
            self.assertEqual(inputs.build(), self.handout)
            self.assertEqual(reviewer.build(), self.review)
        with patch.object(inputs, "git", git), patch.object(Path, "read_bytes",
                lambda p: b"changed" if p.name == "export_reviewer.py" else original(p)):
            with self.assertRaisesRegex(ValueError, "selected commit"):
                reviewer.build()

    def test_changed_revision_and_wrong_oracles(self):
        with ZipFile(BytesIO(reviewer.package("b"*40, read))) as z:
            self.assertNotEqual(json.loads(z.read("review.json"))["inputs_sha256"],
                                sha256(self.handout).hexdigest())
        for index, field in ((2, "request_sha256"), (7, "cases_sha256"),
                             (8, "cases_sha256"), (9, "cases_sha256")):
            path = reference(index)
            oracle = json.loads(read(path))
            oracle[field] = "0"*64
            with self.assertRaisesRegex(ValueError, "unmatched oracle"):
                reviewer.package(REVISION, lambda p: encode(oracle) if p == path else read(p))

    def test_documented_commands_in_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            review, answers = Path(tmp)/"review", Path(tmp)/"answers"
            answers.mkdir()
            with ZipFile(BytesIO(self.review)) as z:
                z.extractall(review)
            start = (review/"START.md").read_text(encoding="utf-8")
            for index, (command, filename, count) in enumerate(COMMANDS, 1):
                with self.subTest(index=index):
                    folder = f"experiments/interop-{index:03}/"
                    args = f"-I -S -B {folder}{command} ../answers/{filename}"
                    self.assertIn("python3 "+args, start)
                    correct = self.first if index == 1 else json.loads(read(reference(index)))
                    reply = deepcopy(correct)

                    def run():
                        (answers/filename).write_bytes(encode(reply))
                        return subprocess.run([sys.executable, *args.split()], cwd=review,
                                              env={}, capture_output=True, timeout=15)

                    good = run()
                    self.assertEqual(good.returncode, 0, good.stderr)
                    result = json.loads(good.stdout)
                    self.assertEqual((result["matched"], result["total"], result["failed"]),
                                     (count, count, []))
                    self.assertFalse(result["independent_implementation_established"])
                    self.assertFalse(result["release_approved"])
                    row = reply["answers"][0]
                    if index in (4, 6):
                        row["steps"][0]["code"] = "wrong"
                    elif index == 5:
                        row["sessions"][0][0]["code"] = "wrong"
                    elif index == 7:
                        row["created"] ^= 1
                    elif index == 8:
                        row["steps"][0]["code"] = "MATCH"
                    elif index == 9:
                        row["steps"][0]["lane"] ^= 1
                    else:
                        row["code"] = "wrong"
                    bad = run()
                    self.assertEqual(bad.returncode, 1, bad.stderr)
                    self.assertEqual(json.loads(bad.stdout)["failed"], [1])
                    if index in (8, 9):
                        self.assertEqual(json.loads(bad.stdout)["first_difference"], {"1": 1})
                    reply = correct.copy()
                    reply["cases_sha256" if index in (7, 8, 9) else "request_sha256"] = "0"*64
                    stale = run()
                    self.assertNotEqual(stale.returncode, 0)
                    self.assertEqual(stale.stdout, b"")
                    self.assertIn(b"invalid", stale.stderr.lower())
