"""Receipt reporting controls outside the signed process schedule."""
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recovery import ReportingJournal
from bcp.journal import Journal
from bcp.wire import Reject, digest


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"sender.db"
        self.msg = bytes(range(32))
        self.h = digest(b"same")
        self.deadlines = {self.msg: SimpleNamespace(deadline=100)}

    def start(self, db, src=1):
        db.remember_request(src, 3, self.msg, self.h, b"same")

    def reply(self, db, phase, src=1):
        db.receipt(src, 3, self.msg, self.h, phase, b"done" if phase == 2 else b"")

    def test_existing_completed_receipt_has_no_clock_or_new_notification(self):
        with closing(Journal(self.path)) as db:
            self.start(db)
            self.reply(db, 2)
        with closing(ReportingJournal(self.path)) as db:
            with db.receiving(1, 99, self.deadlines):
                self.reply(db, 1)
                self.reply(db, 2)
            self.assertEqual(db.restored(1, self.msg), ("COMPLETED", "?", "?"))
            self.assertEqual(db.pending(), [])

    def test_preexisting_acceptance_does_not_inherit_completion_time(self):
        with closing(Journal(self.path)) as db:
            self.start(db)
            self.reply(db, 1)
        with closing(ReportingJournal(self.path)) as db:
            with db.receiving(1, 101, self.deadlines):
                self.reply(db, 2)
        with closing(ReportingJournal(self.path)) as db:
            self.assertEqual(db.restored(1, self.msg), ("COMPLETED", "?", "late"))
            self.assertEqual(db.pending(), [(1, self.msg, 2)])

    def test_new_clock_domain_does_not_retime_first_reply(self):
        with closing(ReportingJournal(self.path)) as db:
            self.start(db)
            with db.receiving(1, 100, self.deadlines):
                self.reply(db, 1)
        with closing(ReportingJournal(self.path)) as db:
            self.reply(db, 2)
            self.assertEqual(db.restored(1, self.msg), ("COMPLETED", "ok", "?"))
            self.assertEqual(db.pending(), [(1, self.msg, 1), (1, self.msg, 2)])
            db.acknowledge(1, self.msg, 1)
            db.acknowledge(1, self.msg, 1)
            self.assertEqual(db.pending(), [(1, self.msg, 2)])

    def test_source_scope_and_error_preserve_prior_advance(self):
        with closing(ReportingJournal(self.path)) as db:
            self.start(db)
            self.start(db, 2)
            with db.receiving(1, 99, self.deadlines):
                self.reply(db, 2)
            db.receipt(1, 3, self.msg, self.h, 0, b"", 1)
            db.receipt(2, 3, self.msg, self.h, 0, b"", 1)
            self.assertEqual(db.restored(1, self.msg), ("COMPLETED", "ok", "ok"))
            self.assertEqual(db.restored(2, self.msg), ("UNKNOWN", "-", "-"))
            with db.receiving(2, 101, self.deadlines):
                self.reply(db, 2, 2)
            db.acknowledge(1, self.msg, 2)
            self.assertEqual(db.pending(), [(2, self.msg, 2)])
            self.assertEqual(db.restored(2, self.msg), ("COMPLETED", "late", "late"))

    def test_unmatched_and_conflicting_records_create_no_notification(self):
        with closing(ReportingJournal(self.path)) as db:
            with self.assertRaisesRegex(Reject, "UNKNOWN"):
                self.reply(db, 1)
            self.assertEqual(db.restored(1, self.msg), ("EMPTY", "-", "-"))
            self.start(db)
            self.reply(db, 2)
            db.acknowledge(1, self.msg, 2)
            with self.assertRaisesRegex(Reject, "MESSAGE_CONFLICT"):
                db.receipt(1, 3, self.msg, self.h, 2, b"different")
            self.assertEqual(db.pending(), [])

    def test_atomic_rollback_on_local_write_error(self):
        with closing(ReportingJournal(self.path)) as db:
            self.start(db)
            db.db.execute("""CREATE TEMP TRIGGER fail BEFORE INSERT ON observations
                             BEGIN SELECT RAISE(ABORT, 'local failure'); END""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "local failure"):
                self.reply(db, 1)
        with closing(ReportingJournal(self.path)) as db:
            self.assertEqual(db.restored(1, self.msg), ("UNKNOWN", "-", "-"))
            self.assertEqual(db.pending(), [])
            self.assertEqual(db.db.execute("SELECT * FROM receipts").fetchall(), [])
