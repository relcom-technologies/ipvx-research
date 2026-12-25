"""One public trace and a fresh Python publisher checked by two local readers."""
from collections import Counter
import gzip
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import publication_trial as trial

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1] / "data" / "reader-exercise"
DIGEST = "75304e87dafb27f97bf0728d2c7aaa124600babedae3341c7d23c73ee5c8ec47"
ANSWERS = "6e34c7daefdbcd660db12daa81f70997531fa87cbec7909ab58ca8fbba2002d2"


def public_input():
    with gzip.open(KIT/"publication-input.txt.gz", "rb") as f:
        data = f.read(700001)
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected public input")
    return data


class SignedTranscript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = public_input()
        cls.answers = (KIT/"publication-expected.txt").read_bytes()
        cls.report = json.loads((KIT/"publication-result.json").read_bytes())
        cls.directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.cli = cls.directory/"read"
        subprocess.run(["go", "build", "-trimpath", "-o", cls.cli, HERE/"publication.go"],
                       check=True, timeout=100)

    def verify_go(self, data):
        result = subprocess.run([self.cli], input=data, capture_output=True, timeout=15, check=True)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout, self.answers)

    def test_public_tape_go(self):
        self.verify_go(self.samples)

    def test_public_tape_python(self):
        rows = trial.replay(self.samples.decode("ascii").splitlines())
        self.assertEqual(trial.encode([" ".join(map(str, row)) for row in rows]), self.answers)

    def test_coverage_and_offsets(self):
        self.assertEqual(sha256(self.answers).hexdigest(), ANSWERS)
        self.assertEqual(self.report["public_sha256"], DIGEST)
        self.assertEqual(self.report["decisions_sha256"], ANSWERS)
        answers = self.answers.decode("ascii").splitlines()
        self.assertEqual(len(answers), self.report["rows"])
        self.assertEqual(len(answers), 562)
        self.assertEqual(Counter(row.split()[0] for row in answers), {
            "ACCEPT": 477, "STATE_UNAVAILABLE": 41, "STATE_STALE": 38,
            "FINALITY_REQUIRED": 2, "STATE_CONFLICT": 2, "TIME_UNTRUSTED": 2,
        })
        start = 0
        for group in sorted(self.report["series"].values(), key=lambda s: s["start"]):
            self.assertEqual(group["start"], start+1)
            rows = [line.split() for line in answers[start:start+group["rows"]]]
            self.assertEqual(Counter(r[0] for r in rows), group["states"])
            if "paths" in group:
                self.assertEqual([r[2:] for r in rows if r[0] == "ACCEPT"], group["paths"])
            start += group["rows"]
        self.assertEqual(start, 562)

    def test_staged_permissions_are_not_just_freshness(self):
        expected = [
            ["OK/2", "OK/2"], ["OK/2", "OK/2"],
            ["OK/2", "POLICY_DENIED"], ["OK/2", "POLICY_DENIED"],
            ["POLICY_DENIED", "POLICY_DENIED"], ["POLICY_DENIED", "POLICY_DENIED"],
            ["POLICY_DENIED", "POLICY_DENIED"], ["KEY_REVOKED", "KEY_REVOKED"],
        ]
        for stage in ("contracts", "permuted"):
            group = self.report["series"][stage]
            self.assertEqual(group["paths"], expected)
            self.assertEqual(group["states"], {"ACCEPT": 8, "STATE_UNAVAILABLE": 12})

    def test_lease_and_history(self):
        rows = self.answers.decode("ascii").splitlines()
        self.assertEqual(rows[537:540], [
            "FINALITY_REQUIRED 9 - -", "ACCEPT 9 OK/2 OK/2", "FINALITY_REQUIRED 9 - -",
        ])
        self.assertEqual(rows[540:544], [
            "ACCEPT 1 OK/2 OK/2", "ACCEPT 1 OK/2 OK/2", "STATE_UNAVAILABLE 1 - -", "ACCEPT 2 OK/2 OK/2",
        ])
        self.assertEqual(rows[547], "STATE_STALE 1 - -")

    def test_foreign_publisher_then_genuine_record(self):
        # Both genuine first records use the same context and clocks.
        runs = []
        for line in self.samples.decode("ascii").splitlines():
            if line[0] in "ST":
                runs.append([])
            runs[-1].append(line)
        first, second = runs[3], runs[4]  # retention and lease
        self.assertEqual(first[0].split()[2:], second[0].split()[2:])
        self.assertNotEqual(first[0].split()[1], second[0].split()[1])
        self.assertEqual(first[1].split()[1:3], second[1].split()[1:3])
        self.assertEqual(first[1].split()[4][:-128], second[1].split()[4][:-128])
        genuine = second[1]
        changed = genuine.split()
        changed[4] = first[1].split()[4]
        lines = [second[0], " ".join(changed), genuine, second[0], genuine]
        expected = [("STATE_UNAVAILABLE", 0, "-", "-")]*2+[("ACCEPT", 1, "OK/2", "OK/2")]
        self.assertEqual(trial.replay(lines), expected)
        result = subprocess.run([self.cli], input=trial.encode(lines), capture_output=True,
                                timeout=5, check=True)
        self.assertEqual(result.stdout, trial.encode([" ".join(map(str, r)) for r in expected]))

    def test_reject_bad_transcript_syntax(self):
        header, first = self.samples.splitlines(keepends=True)[:2]
        for data in (first, header[:-1], header+b"\n", header+b"R 0 0 - - x\n",
                     header+b"R 0 00 - - -\n", header+b"R 0 1 - - - \n", b"x"*5000+b"\n"):
            with self.subTest(length=len(data)):
                run = subprocess.run([self.cli], input=data, capture_output=True, timeout=5)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(run.stdout, b"")

    def test_fresh_signers(self):
        events, decisions = [], []
        for _, lines, rows in trial.series():
            events.extend(lines)
            decisions.extend(rows)
        old = self.samples.decode("ascii").splitlines()
        self.assertEqual(len(events), len(old))

        def keys(trace):
            # Six genuine publisher setups precede the negative controls.
            return {line.split()[1] for line in [r for r in trace if r[0] in "ST"][:6]}

        self.assertEqual(len(keys(events) | keys(old)), 12)
        self.assertEqual(trial.encode([" ".join(map(str, r)) for r in decisions]), self.answers)
        self.verify_go(trial.encode(events))
