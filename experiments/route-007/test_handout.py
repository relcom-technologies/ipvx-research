"""The isolated handout exposes only control frames and empty answers."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import sys
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare import compare, read
from handoff import build, shared

document, manifest = shared.document, shared.manifest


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
        names.update(c+"/"+p for c in "ABCDE" for p in ("control.pcap", "index.json"))
        self.assertEqual(set(self.task), names)
        self.assertEqual(set(self.review), {"START.md", "compare.py", "observed.json", "sources.json"})
        inputs = {k: v for k, v in self.task.items() if k != "answer-template.json"}
        self.assertEqual(self.template["exercise"], sha256(manifest(inputs)).hexdigest())
        self.assertEqual(len(self.template["links"]), 5)
        self.assertEqual(len(self.template["decisions"]), 40)
        self.assertEqual([x["case"] for x in self.template["links"]], list("ABCDE"))
        for table, fixed in (("links", {"case"}), ("decisions", {"case", "at_us", "source"})):
            for answer in self.template[table]:
                self.assertEqual({k for k, v in answer.items() if v is not None}, fixed)

    def test_control_only(self):
        for case in "ABCDE":
            obj = document(self.task[case+"/index.json"])
            self.assertEqual(set(obj), {"frames", "capture_sha256", "windows", "roster"})
            raw = self.task[case+"/control.pcap"]
            self.assertEqual(obj["capture_sha256"], sha256(raw).hexdigest())
            pos = 24
            completed = {}
            for a, b, tx, rx in obj["frames"]:
                sec, us, n, size = unpack_from("<IIII", raw, pos)
                self.assertEqual(n, size)
                self.assertEqual((sec-2_000_000_000)*1_000_000+us, rx)
                self.assertLessEqual(tx, rx)
                kind = raw[pos+16+20]
                self.assertIn(kind, (1, 2, 3, 4))
                if kind == 3:
                    link = tuple(sorted((a, b)))
                    completed.setdefault(link, []).append((rx, a))
                pos += 16+n
            self.assertEqual(pos, len(raw))
            row, = [v for v in self.expected["links"] if v["case"] == case]
            self.assertEqual(len(completed), 52)
            self.assertEqual(row["sessions"], sum(map(len, completed.values())))
            self.assertEqual(row["setup_us"], max(v[0][0] for v in completed.values()))
            self.assertEqual(row["reversals"], sum(v[0][1] != v[-1][1] for v in completed.values()))
            boots = sorted((int(k), w[1][0]) for k, w in obj["windows"].items() if len(w) > 1)
            final = [max(v[-1][0] for pair, v in completed.items() if k in pair)-start
                     for k, start in boots]
            self.assertEqual(row["reconnect_us"], final)

    def test_difference_and_types(self):
        answer, digest = read(Path(__file__).with_name("first.json"))
        self.assertEqual(digest, "22cdd4ff5ebba0f837cbe1d5099fd6632dee2f15f8d1a16dcb2233b64821a00e")
        self.assertEqual(compare(self.expected, answer)["matched"], 45)
        self.assertEqual(compare(self.expected, self.template)["matched"], 0)
        self.assertEqual(compare(self.expected, self.expected)["matched"], 45)
        for table, field in (("links", "sessions"), ("links", "held"), ("links", "crossings"),
                             ("links", "stale_rejections"), ("links", "reversals"),
                             ("decisions", "source")):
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
