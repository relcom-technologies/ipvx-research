"""Local reports after authenticated delivery and separated offline inputs."""
from io import BytesIO
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from settlement import Reports
from settlement_cases import cases, inputs
from settlement_kit import build, shared
from settlement_review import digest, INPUT, ANSWER, reports
from bcp.journal import Journal
from bcp.wire import Reject
from retry import Flow, LIMIT


class Client(unittest.TestCase):
    def setUp(self):
        self.journal = Journal()
        self.addCleanup(self.journal.close)
        self.flow = Flow(SimpleNamespace(journal=self.journal, local_nft=1), 2, None)
        self.client = Reports(self.flow)
        self.body = bytes(208)
        self.x, self.y = bytes(32), bytes(range(32))
        self.start(0, self.x)

    def start(self, at, msg):
        self.client.tick(at)
        self.flow.start(at, (1, 2), msg, self.body)
        self.client.started()

    def reply(self, at, msg, phase, commit=True):
        h = digest(self.body)
        if commit:
            self.journal.receipt(1, 2, msg, h, phase, h if phase == 2 else b"")
        fields = dict(source=2, destination=1, message=msg, request_hash=h, path=(2, 1))
        frame = SimpleNamespace(kind=6, fields=fields)
        self.client.receipt(at, SimpleNamespace(action="DELIVER", disposition="RECEIPT", frame=frame))

    def test_exact_limit_and_late_completion(self):
        self.reply(LIMIT, self.x, 1)
        self.assertEqual(self.client.snapshot(), (None, (("ACCEPTED", "ok", "-"),)))
        self.start(LIMIT, self.y)
        self.reply(LIMIT+1, self.x, 2)
        self.assertEqual(self.client.snapshot(),
                         (self.y, (("COMPLETED", "ok", "late"), ("WAIT", "-", "-"))))

    def test_no_timer_before_late_receipt(self):
        self.reply(LIMIT+1, self.x, 2)
        self.assertEqual(self.client.snapshot(), (None, (("COMPLETED", "late", "late"),)))
        self.assertIsNone(self.flow.avoid)

    def test_silence_releases_only_after_deadline(self):
        self.client.tick(LIMIT)
        self.assertEqual(self.client.snapshot()[0], self.x)
        self.client.tick(LIMIT+1)
        self.assertEqual(self.client.snapshot(), (None, (("UNKNOWN", "-", "-"),)))
        self.assertEqual(self.journal.db.execute("SELECT COUNT(*) FROM requests").fetchone(), (1,))
        self.assertFalse(self.journal.db.execute("SELECT * FROM receipts").fetchall())
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.client.tick(LIMIT)

    def test_duplicate_and_older_phase_never_clear_y(self):
        self.start(LIMIT+1, self.y)
        self.reply(LIMIT+2, self.x, 2)
        stable = self.client.snapshot()
        for phase in (1, 2):
            self.reply(LIMIT+3, self.x, phase)
            self.assertEqual(self.client.snapshot(), stable)
        self.assertEqual(stable[0], self.y)
        self.reply(2*LIMIT+1, self.y, 2)
        self.assertEqual(self.client.snapshot(),
                         (None, (("COMPLETED", "late", "late"), ("COMPLETED", "ok", "ok"))))

    def test_local_record_required(self):
        for msg, reason in ((self.x, "INVALID_PAYLOAD"), (self.y, "UNKNOWN")):
            with self.assertRaisesRegex(Reject, reason):
                self.reply(1, msg, 2, commit=False)
        self.assertEqual(self.client.snapshot(), (self.x, (("WAIT", "-", "-"),)))


class Exercise(unittest.TestCase):
    def test_schedule_and_local_history(self):
        matrix = list(cases())
        self.assertEqual(len(matrix), 160)
        # When both X replies are lost, reversing loss order is unobservable.
        self.assertEqual(len({(c.src, c.p, c.b, c.phase, c.withdraw) for c in matrix}), 152)
        self.assertEqual(digest(inputs()).hex(), INPUT)
        lines = inputs().decode("ascii").splitlines()
        self.assertEqual(len(lines), 2312)
        answers = []
        for c in matrix:
            prefix = f"{c.number} "
            answers.extend(reports(line for line in lines if line.startswith(prefix)))
        self.assertEqual(digest("".join(answers).encode("ascii")).hex(), ANSWER)

    def test_public_handoffs(self):
        archives = build()
        self.assertEqual(set(archives), {"exercise.zip", "review.zip", "reader.zip"})
        for name, data in archives.items():
            with ZipFile(BytesIO(data)) as z:
                files = {f: z.read(f) for f in z.namelist() if f != "SHA256SUMS.txt"}
                self.assertEqual(z.read("SHA256SUMS.txt"), shared.manifest(files))
                if name == "exercise.zip":
                    self.assertEqual(set(files), {"START.md", "events.txt"})
                    self.assertEqual(files["events.txt"], inputs())
                    self.assertEqual(files["START.md"], (HERE/"settlement-exercise.md").read_bytes())
                elif name == "review.zip":
                    self.assertEqual(set(files), {"START.md", "expected.txt"})
                    self.assertEqual(digest(files["expected.txt"]).hex(), ANSWER)
                else:
                    self.assertIn("experiments/route-009/settlement_wire.py", files)
                    self.assertFalse({"settlement.py", "settlement.c", "settlement_run.py",
                                      "grant_evm.py", "expected.txt", "events.txt"}
                                     & {Path(f).name for f in files})
