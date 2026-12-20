"""Exercise the two STREAM-018 archives without a checkout, network or responder."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZIP_STORED

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check18
import export18


REVISION = "a"*40
FORMAT = b"IXA1\x00\x01"+bytes(50)
CLOSED = b"IXA1\x00\x08"+bytes(50)


def encode(value):
    return (json.dumps(value)+"\n").encode()


def digest(raw):
    return sha256(raw).hexdigest()


def histories():
    rows = (("empty", b"", 0, b""), ("partial", b"\xff"*111, 1, b""),
            ("bad-1", bytes(112), 0, FORMAT),
            ("closed-2", bytes(224)+b"\x00", 1, FORMAT+CLOSED))
    cases = encode(dict(schema="STREAM-018/cases/1",
                        cases=[dict(id=k, bytes=raw.hex()) for k, raw, _, _ in rows]))
    expected = encode(dict(schema="STREAM-018/answers/1", cases_sha256=digest(cases),
                           answers=[dict(id=k, exit=s, bytes=r.hex()) for k, _, s, r in rows]))
    return cases, expected


class Compare(unittest.TestCase):
    def setUp(self):
        self.cases, self.expected = histories()

    def compare(self, raw):
        return check18.verify(self.cases, self.expected, raw)

    def test_exact_or_first_difference_in_order(self):
        reply = json.loads(self.expected)
        self.assertEqual(self.compare(json.dumps(reply, indent=2).encode()), dict(
            total=4, matched=4, failed=[], first_difference={},
            independent_implementation_established=False, release_approved=False))
        rows = reply["answers"]
        rows[0]["exit"] = 1
        rows[1]["bytes"] = FORMAT.hex()
        rows[2]["bytes"] = ""
        rows[3]["bytes"] = (FORMAT+FORMAT).hex()
        report = self.compare(encode(reply))
        self.assertEqual(report["matched"], 0)
        self.assertEqual(report["failed"], ["empty", "partial", "bad-1", "closed-2"])
        self.assertEqual(report["first_difference"], {"empty": 0, "partial": 1,
                                                       "bad-1": 1, "closed-2": 2})

    def test_envelopes_and_order(self):
        doc = json.loads(self.expected)
        rows = doc["answers"]
        for bad in (None, [], dict(doc, extra=True), dict(doc, schema="STREAM-018/answers/2"),
                    dict(doc, cases_sha256="0"*64), dict(doc, answers=rows[:-1]),
                    dict(doc, answers=list(reversed(rows))), dict(doc, answers=[rows[1], *rows[1:]])):
            with self.assertRaises(ValueError):
                self.compare(encode(bad))
        for raw in (self.expected.replace(b'"exit": 0', b'"exit": 0, "exit": 0'),
                    self.expected+b"{}", b"\xff", b"["*5000, self.expected.ljust(check18.LIMIT+1)):
            with self.assertRaises(ValueError):
                self.compare(raw)
        self.assertEqual(self.compare(self.expected.ljust(check18.LIMIT))["matched"], 4)

    def test_answer_fields(self):
        for bad in (dict(extra=0), dict(id=1), dict(exit=False), dict(exit=0.0),
                    dict(exit=2), dict(exit=float("nan")), dict(exit="0"),
                    dict(bytes="AA"*56), dict(bytes="  "*56), dict(bytes="00"*55),
                    dict(bytes="0"), dict(bytes=None)):
            doc = json.loads(self.expected)
            doc["answers"][2].update(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.compare(encode(doc))

    def test_case_identifiers_and_bytes(self):
        for bad in (dict(id=""), dict(id=1), dict(id="partial"), dict(id="a"*49),
                    dict(id="A"), dict(id="a\n"), dict(id="a_b"), dict(bytes="0"),
                    dict(bytes="ab ef"), dict(bytes="AA"), dict(extra=True)):
            doc = json.loads(self.cases)
            doc["cases"][0].update(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check18.cases(encode(doc))
        with self.assertRaises(ValueError):
            check18.verify(self.cases+b" ", self.expected, self.expected)

    def test_reference_must_match_complete_prefix_and_final_exit(self):
        for bad in (dict(exit=0), dict(bytes=FORMAT.hex()), dict(bytes=(FORMAT+CLOSED*2).hex())):
            doc = json.loads(self.expected)
            doc["answers"][-1].update(bad)
            with self.assertRaises(ValueError):
                check18.verify(self.cases, encode(doc), self.expected)


class Archives(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        snapshot = self.work/export18.PREFIX
        snapshot.mkdir(parents=True)
        self.cases, self.expected = histories()
        (snapshot/"cases.json").write_bytes(self.cases)
        (snapshot/"expected.json").write_bytes(self.expected)
        (snapshot/"profile.md").write_bytes(b"# Fixture\n")
        for name in ("check18.py", "export18.py"):
            (snapshot/name).write_bytes((HERE/name).read_bytes())

    def read(self, name):
        return (self.work/name).read_bytes()

    def unpack(self, data, names):
        with ZipFile(BytesIO(data)) as archive:
            self.assertEqual(archive.namelist(), sorted(names | {"SHA256SUMS.txt"}))
            self.assertTrue(all(i.compress_type == ZIP_STORED for i in archive.infolist()))
            files = {name: archive.read(name) for name in names}
            sums = "".join(f"{digest(files[k])}  {k}\n" for k in sorted(files))
            self.assertEqual(archive.read("SHA256SUMS.txt"), sums.encode())
            return files

    def test_inventory_and_binding(self):
        handout, review = export18.package(REVISION, self.read)
        self.assertEqual((handout, review), export18.package(REVISION, self.read))
        inputs = self.unpack(handout, {"START.md", "profile.md", "cases.json", "answer-template.json"})
        files = self.unpack(review, {"START.md", "review.json", "cases.json", "expected.json", "check18.py"})
        self.assertEqual(inputs["cases.json"], self.cases)
        self.assertEqual(files["cases.json"], self.cases)
        self.assertEqual(files["expected.json"], self.expected)
        self.assertEqual(files["check18.py"], (HERE/"check18.py").read_bytes())
        self.assertIn(digest(handout).encode(), files["START.md"])
        self.assertIn(digest(self.cases).encode(), inputs["START.md"])
        self.assertEqual(json.loads(files["review.json"]), dict(
            schema="STREAM-018/review/1", revision=REVISION, total=4, inputs_sha256=digest(handout),
            cases_sha256=digest(self.cases), expected_sha256=digest(self.expected)))
        template = json.loads(self.expected)
        for row in template["answers"]:
            row.update(exit=None, bytes="")
        self.assertEqual(json.loads(inputs["answer-template.json"]), template)
        changed, reviewed = export18.package("b"*40, self.read)
        self.assertNotEqual(digest(changed), digest(handout))
        self.assertNotEqual(digest(reviewed), digest(review))

    def test_snapshot_and_exclusive_output(self):
        with patch.object(export18.inputs, "snapshot", return_value=(REVISION, self.read)):
            args = ["export18.py", self.work/"inputs.zip", self.work/"review.zip"]
            out = StringIO()
            with redirect_stdout(out):
                export18.main(args)
            hashes = [digest(p.read_bytes()) for p in args[1:]]
            self.assertEqual(out.getvalue().splitlines(), hashes)
            with self.assertRaises(SystemExit):
                export18.main(args)
            self.assertEqual([digest(p.read_bytes()) for p in args[1:]], hashes)
            for name in ("export18.py", "check18.py"):
                path = self.work/export18.PREFIX/name
                original = path.read_bytes()
                path.write_bytes(b"altered")
                with self.assertRaisesRegex(ValueError, "selected commit"):
                    export18.build()
                path.write_bytes(original)
            (self.work/export18.PREFIX/"cases.json").write_bytes(self.cases+b" ")
            with self.assertRaises(ValueError):
                export18.build()

    def test_reviewer_is_standalone(self):
        _, review = export18.package(REVISION, self.read)
        folder = self.work/"review"
        with ZipFile(BytesIO(review)) as archive:
            archive.extractall(folder)
        args = ["-I", "-S", "-B", "check18.py", "../answers.json"]
        self.assertIn("python3 "+" ".join(args), (folder/"START.md").read_text())

        def run(raw, status):
            (self.work/"answers.json").write_bytes(raw)
            result = subprocess.run([sys.executable, *args], cwd=folder, env={},
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, status, result.stderr)
            if status == 2:
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"Invalid", result.stderr)
            else:
                self.assertEqual(result.stderr, b"")
                return json.loads(result.stdout)

        self.assertEqual(run(self.expected, 0)["matched"], 4)
        altered = self.expected.replace(CLOSED.hex().encode(), FORMAT.hex().encode())
        self.assertEqual(run(altered, 1)["first_difference"], {"closed-2": 2})
        run(b"{}", 2)
        (folder/"expected.json").write_bytes(altered)
        run(altered, 2)


if __name__ == "__main__":
    unittest.main()
