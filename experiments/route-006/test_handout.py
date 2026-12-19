"""The isolated handout exposes only control frames and empty answers."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import unittest
from zipfile import ZipFile

from handoff import build, document, manifest
from compare import compare, read


class Handoff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def contents(blob):
            with ZipFile(BytesIO(blob)) as z:
                assert z.testzip() is None
                files = {name: z.read(name) for name in z.namelist()}
                assert len(files) == len(z.namelist())
                assert files.pop("SHA256SUMS.txt") == manifest(files)
                return files
        cls.task, cls.review = map(contents, build())
        cls.template = document(cls.task["answer-template.json"])
        cls.expected = document(cls.review["observed.json"])

    def test_inventory(self):
        names = {"START.md", "registry.json", "wire-format.json", "answer-template.json"}
        names.update(c+"/"+p for c in "ABCD" for p in ("control.pcap", "index.json"))
        self.assertEqual(set(self.task), names)
        self.assertEqual(set(self.review), {"START.md", "compare.py", "observed.json", "sources.json"})
        inputs = {k: v for k, v in self.task.items() if k != "answer-template.json"}
        self.assertEqual(self.template["exercise"], sha256(manifest(inputs)).hexdigest())
        for table, fixed in (("links", {"case"}), ("decisions", {"case", "at_us", "source"})):
            for answer in self.template[table]:
                self.assertEqual({k for k, v in answer.items() if v is not None}, fixed)

    def test_control_only(self):
        for case in "ABCD":
            obj = document(self.task[case+"/index.json"])
            self.assertEqual(set(obj), {"frames", "capture_sha256", "windows", "roster"})
            raw = self.task[case+"/control.pcap"]
            self.assertEqual(obj["capture_sha256"], sha256(raw).hexdigest())
            pos = 24
            for _, _, tx, rx in obj["frames"]:
                sec, us, n, size = unpack_from("<IIII", raw, pos)
                self.assertEqual(n, size)
                self.assertEqual((sec-2_000_000_000)*1_000_000+us, rx)
                self.assertLessEqual(tx, rx)
                self.assertIn(raw[pos+16+20], (1, 2, 3, 4))
                pos += 16+n
            self.assertEqual(pos, len(raw))

    def test_first_difference_and_types(self):
        first, digest = read(Path(__file__).with_name("first.json"))
        self.assertEqual(digest, "c521444dbd5e3af56b232cf12cf42d5b0a66793d6fe965854bcd35e52f7565b5")
        self.assertEqual(compare(self.expected, first)["matched"], 36)
        self.assertEqual(compare(self.expected, self.template)["matched"], 0)
        self.assertEqual(compare(self.expected, self.expected)["matched"], 36)
        for table, field in (("links", "sessions"), ("decisions", "source")):
            for i in range(len(self.expected[table])):
                altered = deepcopy(self.expected)
                altered[table][i][field] = True
                self.assertEqual(compare(self.expected, altered)["failed"],
                                 [{"table": table, "index": i}])
        with self.assertRaisesRegex(ValueError, "wrong exercise"):
            compare(self.expected, dict(self.expected, exercise="different"))
        with self.assertRaisesRegex(ValueError, "answer count"):
            compare(self.expected, dict(self.expected, links=[]))

    def test_untrusted_submission(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as d:
            answer = Path(d)/"answer.json"
            for raw in (b'{"links":[],"links":[]}', b"x"*65537, b"\xff", b"[]*2"):
                answer.write_bytes(raw)
                with self.assertRaises(ValueError):
                    read(answer)
