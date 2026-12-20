"""Check both port workers and reject changes to the saved observations."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from verify_content import DOCUMENT, verify, verify_page
from page_check import records

HERE = Path(__file__).resolve().parent
LAB = HERE/"evidence"
PAGE = (HERE/"page.html").read_bytes()


class PageTest(unittest.TestCase):
    def copy_run(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(shutil.copytree(LAB/"python", Path(tmp.name)/"copy"))

    def test_runs(self):
        go = json.loads((LAB/"go"/"report.json").read_bytes())
        self.assertEqual(go["port_sha256"],
                         "7d36675510bfe4e63e1d69b8fecfad9a92c52b4360fcee41ea6848c39ec23ce1")
        for worker in ("python", "go"):
            self.assertEqual(verify(LAB/worker, worker),
                             dict(worker=worker, sha256=DOCUMENT, page_bytes=4788,
                                  frames=dict(cut=17, page=164), octets=dict(cut=11758, page=177256)))

    def test_no_partial_or_replaced_files(self):
        folder = self.copy_run()
        (folder/"cut.html").write_bytes(PAGE[:128])
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            verify(folder, "python")
        folder = self.copy_run()
        for data in (PAGE[:128], PAGE[:-1]+b"!", b"<script>throw 1</script>"):
            (folder/"received.html").write_bytes(data)
            with self.assertRaisesRegex(ValueError, "unexpected page"):
                verify(folder, "python")

    def test_cut_is_not_completion(self):
        raw = (LAB/"python"/"cut.pcap").read_bytes()
        for data, case in ((raw, "page"), (raw[:-1], "cut"), (raw+raw[24:], "cut")):
            with self.assertRaises(ValueError):
                verify_page(data, case, PAGE)
        with self.assertRaisesRegex(ValueError, "page chunk"):
            verify_page(raw, "cut", PAGE[:-1]+b"!")

    def test_wrong_report(self):
        folder = self.copy_run()
        report = folder/"report.json"
        original = report.read_bytes()
        for key, value in (("published", True), ("receipts", True), ("delivered", 2),
                           ("refusal", ""), ("request", "00"*16)):
            row = json.loads(original)
            row["cases"]["cut"]["decisions"][key] = value
            report.write_text(json.dumps(row), encoding="ascii")
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "report mismatch"):
                verify(folder, "python")
        report.write_bytes(b'{"cases":{},'+original[1:])
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            verify(folder, "python")

    def test_rehashed_corruption(self):
        folder = self.copy_run()
        report, trace = folder/"report.json", folder/"cut.pcap"
        row = json.loads(report.read_bytes())
        raw = trace.read_bytes()
        frames, _ = records(raw, 17)
        for i in (8, 10, 11, 12, 14, 15, 16):
            frame = frames[i]
            data = raw.replace(frame, frame[:-1]+bytes([frame[-1]^1]), 1)
            trace.write_bytes(data)
            row["cases"]["cut"]["sha256"] = sha256(data).hexdigest()
            report.write_text(json.dumps(row), encoding="ascii")
            with self.subTest(frame=i), self.assertRaises(ValueError):
                verify(folder, "python")

    def test_wrong_receipt_and_replayed_chunk(self):
        raw = (LAB/"go"/"page.pcap").read_bytes()
        frames, _ = records(raw, 164)
        for i, j in ((16, 12), (18, 14), (19, 15), (15, 19)):
            self.assertEqual(len(frames[i]), len(frames[j]))
            with self.subTest(frame=i), self.assertRaises(ValueError):
                verify_page(raw.replace(frames[i], frames[j], 1), "page", PAGE)
