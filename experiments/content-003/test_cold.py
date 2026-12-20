"""Check real cold captures and reject crossed, retimed or corrupted records."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import tempfile
import unittest

from replay_cold import HERE, review, verify, verify_challenges
from boot_check import records, verify_bootstrap

LAB = HERE/"evidence"


class ColdTest(unittest.TestCase):
    def copy_step(self, step):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(shutil.copytree(LAB/"python"/step, Path(tmp.name)/step))
        history = json.loads((LAB/"python/browser.json").read_bytes())["history"]
        return folder, next(x["request"] for x in history if x["step"] == step)

    def test_browser_and_ethernet(self):
        self.assertEqual(review(LAB, recorded=True), dict(challenges=22, runs=[
            dict(worker=w, frames=345, bootstrap=56, attempts=4, transfers=3,
                 documents=2, statuses=[200, 409, 200, 503, 404, 404]) for w in ("python", "go")]))

    def test_wrong_boot_records(self):
        raw = (LAB/"python/first/boot.pcap").read_bytes()
        frames, _ = records(raw, 15)
        for i, orig in enumerate(frames):
            changed = orig[:-1]+bytes([orig[-1]^1])
            with self.subTest(frame=i), self.assertRaises(ValueError):
                verify_bootstrap(raw.replace(orig, changed, 1), "page")
        with self.assertRaisesRegex(ValueError, "challenge"):
            verify_challenges([LAB/"python/first", LAB/"python/first"])

    def test_wrong_invitation(self):
        raw = (LAB/"go/first/boot.pcap").read_bytes()
        frames, _ = records(raw, 15)
        other, _ = records((LAB/"go/reopened/boot.pcap").read_bytes(), 15)
        with self.assertRaises(ValueError):
            verify_bootstrap(raw.replace(frames[1], other[1], 1), "page")

    def test_no_application_result_after_rejection(self):
        for name in ("received.html", "page.pcap", "bad.pcap"):
            folder, request = self.copy_step("untrusted")
            with self.subTest(file=name), self.assertRaisesRegex(ValueError, "unexpected files"):
                (folder/name).write_bytes(b"unexpected")
                verify(folder, "python", "bad", request)

    def test_wrong_refusal(self):
        folder, request = self.copy_step("untrusted")
        report = folder/"report.json"
        report.write_bytes(report.read_bytes().replace(b"ROOT_MISMATCH", b"OTHER_FAILURE"))
        with self.assertRaisesRegex(ValueError, "rejection mismatch"):
            verify(folder, "python", "bad", request)
        raw = (folder/"boot.pcap").read_bytes()
        with self.assertRaisesRegex(ValueError, "wrong corruption"):
            verify_bootstrap(raw[:-1]+bytes([raw[-1]^1]), "bad")

    def test_order_across_captures(self):
        for step, case in (("first", "page"), ("interrupted", "cut")):
            folder, request = self.copy_step(step)
            path = folder/"boot.pcap"
            raw = bytearray(path.read_bytes())
            count = 15 if case == "page" else 16
            data = (folder/(case+".pcap")).read_bytes()
            # Tie the final state delivery to the start of data or the
            # conflict to its last input, preserving all other metadata.
            _, times = records(data, 164 if case == "page" else 17)
            frames, _ = records(bytes(raw), count)
            offset = len(raw)-len(frames[-1])-16
            stamp = times[0] if case == "page" else times[-1]
            struct.pack_into("<II", raw, offset, *stamp)
            path.write_bytes(raw)
            report = folder/"report.json"
            row = json.loads(report.read_bytes())
            row["bootstrap"].update(sha256=sha256(raw).hexdigest(), last_us=stamp[0]*1000000+stamp[1])
            report.write_text(json.dumps(row), encoding="ascii")
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "before"):
                verify(folder, "python", case, request)

    def test_omitted_conflict(self):
        raw = (LAB/"go/interrupted/boot.pcap").read_bytes()
        frames, _ = records(raw, 16)
        with self.assertRaises(ValueError):
            verify_bootstrap(raw[:-(16+len(frames[-1]))], "cut")
        with self.assertRaisesRegex(ValueError, "conflict"):
            verify_bootstrap(raw[:-1]+bytes([raw[-1]^1]), "cut")

    def test_different_update_from_another_slot(self):
        raw = (LAB/"python/first/boot.pcap").read_bytes()
        frames, _ = records(raw, 15)
        with self.assertRaises(ValueError):
            verify_bootstrap(raw.replace(frames[9], frames[4], 1), "page")
