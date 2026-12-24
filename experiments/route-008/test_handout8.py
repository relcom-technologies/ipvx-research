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
from handoff import build, ingress_losses, shared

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
        fields = {"case", "preboot_drops", "rate_rejections", "retries", "setup_us", "sessions",
                  "outage_drops", "reconnect_us", "crossings", "held", "stale_rejections",
                  "losses", "direct_returns", "ordinary_returns"}
        for row in self.template["links"]:
            self.assertEqual(set(row), fields)
        self.assertEqual([x["case"] for x in self.template["links"]], list("ABCDE"))
        for table, fixed in (("links", {"case"}), ("decisions", {"case", "at_us", "source"})):
            for answer in self.template[table]:
                self.assertEqual({k for k, v in answer.items() if v is not None}, fixed)

    def test_control_only(self):
        for case in "ABCDE":
            obj = document(self.task[case+"/index.json"])
            self.assertEqual(set(obj), {"frames", "capture_sha256", "windows", "roster", "loss"})
            raw = self.task[case+"/control.pcap"]
            self.assertEqual(obj["capture_sha256"], sha256(raw).hexdigest())
            faults = set(obj["loss"])
            self.assertEqual(sorted(faults), obj["loss"])
            self.assertTrue(faults)
            pos = 24
            completed, recovery, ready = {}, {}, {}
            direct = ordinary = 0
            seen = set()
            for a, b, tx, rx in obj["frames"]:
                sec, us, n, size = unpack_from("<IIII", raw, pos)
                self.assertEqual(n, size)
                self.assertEqual((sec-2_000_000_000)*1_000_000+us, rx)
                self.assertLessEqual(tx, rx)
                wire = raw[pos+16:pos+16+n]
                pos += 16+n
                digest = sha256(wire).hexdigest()
                self.assertNotIn(digest, seen)
                seen.add(digest)
                kind, body = wire[20], wire[58:]
                self.assertIn(kind, (1, 2, 3, 4))
                # Direct return transmissions include any lost at the far end.
                proof = kind == 4 and body[168] == 1 and (
                    int.from_bytes(body[160:168], "big")-int.from_bytes(body[152:160], "big") == 2)
                if proof:
                    self.assertEqual(int.from_bytes(body[32:40], "big"), 1)
                    self.assertEqual(int.from_bytes(body[172:204], "big"), a)
                    direct += 1
                if digest in faults:
                    self.assertIn(kind, (3, 4))
                    continue
                link = tuple(sorted((a, b)))
                if kind == 3:
                    sid = body[248:280]
                    if link in completed:
                        recovery[sid] = (b, a)
                    completed.setdefault(link, []).append((rx, sid))
                elif kind == 4:
                    sid = body[:32]
                    # Deduce release times from control traffic only. An
                    # ordinary frame can establish readiness once per session.
                    if recovery.get(sid) == (a, b) and sid not in ready:
                        self.assertEqual(completed[link][-1][1], sid)
                        ready[sid] = rx
                        ordinary += int(not proof)
            self.assertEqual(pos, len(raw))
            self.assertTrue(faults <= seen)
            row, = [v for v in self.expected["links"] if v["case"] == case]
            self.assertEqual(row["losses"], len(faults))
            self.assertEqual(row["direct_returns"], direct)
            self.assertEqual(row["ordinary_returns"], ordinary)
            self.assertEqual(len(completed), 52)
            self.assertEqual(row["sessions"], sum(map(len, completed.values())))
            self.assertEqual(row["setup_us"], max(v[0][0] for v in completed.values()))
            boots = sorted((int(k), w[1][0]) for k, w in obj["windows"].items() if len(w) > 1)
            final = [max(ready[v[-1][1]] for pair, v in completed.items() if k in pair)-start
                     for k, start in boots]
            self.assertEqual(row["reconnect_us"], final)

    def test_ingress_loss_binding(self):
        frame = "01"*32
        rx = [45, "rx", 8, frame]
        loss = [46, "loss", 8, frame]
        control = {frame}
        self.assertEqual(ingress_losses({7: [rx, loss]}, control), {"loss": [frame]})
        for rows, frames in (([rx], control), ([loss], control), ([rx, loss], set()),
                             ([rx, loss, rx, loss], control), ([rx, [46, "loss", 9, frame]], control)):
            with self.assertRaises(ValueError):
                ingress_losses({7: rows}, frames)

    def test_difference_and_types(self):
        answer, digest = read(Path(__file__).with_name("first.json"))
        self.assertEqual(digest, "dfd5ee8e2bfbf4bcccef7c1a0af67e638cf1f6e40dbd5e47485075679b9a9cbf")
        self.assertEqual(compare(self.expected, answer)["matched"], 45)
        self.assertEqual(compare(self.expected, self.template)["matched"], 0)
        self.assertEqual(compare(self.expected, self.expected)["matched"], 45)
        for table, field in (("links", "sessions"), ("links", "held"), ("links", "crossings"),
                             ("links", "stale_rejections"), ("links", "losses"),
                             ("links", "direct_returns"), ("links", "ordinary_returns"),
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
