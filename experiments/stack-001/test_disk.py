"""Short offline checks. The exit and capacity faults affect only temporary files."""
from contextlib import closing
import errno
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from disk_exercise import A, B, run
from disk_actor import storage_failure
from bcp.journal import Journal
from bcp.wire import Reject, digest
from transfer import ACK, Sender, message_id


ID = b"public stream 01"
ROOT = Path(__file__).resolve().parents[2]


class DiskTransfer(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_published_disk_measurement(self):
        base = json.loads(Path(__file__).with_name("result.json").read_bytes())["results"]
        data = json.loads(Path(__file__).with_name("disk-result.json").read_bytes())
        self.assertEqual(len(data["results"]), 2)
        self.assertFalse(any(data[k] for k in ("network_used", "live_consensus", "independent_operators")))
        for ref, row in zip(base, data["results"], strict=True):
            for field in ("source_nft", "destination_nft", "compact", "bytes", "source_sha256",
                          "destination_sha256", "full_frames", "compact_records", "body_bytes",
                          "new_deliveries", "duplicates", "completed_receipts", "relay_after_withdrawal",
                          "source_after_withdrawal", "primary_stopped"):
                self.assertEqual(row[field], ref[field])
            self.assertEqual(row["dropped_receipt"]["message"], row["alternate_retry"]["message"])
            self.assertNotEqual(row["dropped_receipt"]["packet"], row["alternate_retry"]["packet"])
            self.assertEqual(row["dropped_receipt"]["at_chunk"], 3908)
            for db, counts in ((row["sender"], (7814, 0, 7813, 7813)),
                               (row["receiver"], (0, 7813, 0, 0))):
                self.assertEqual(tuple(db[k] for k in ("requests", "deliveries", "receipts", "completed")), counts)
                self.assertGreater(db["sqlite_bytes"], 0)
                self.assertEqual(db["sqlite_bytes"] % db["page_size"], 0)

    def test_disk_actors_verify_both_journals(self):
        for source in (A, B):
            r = run(source, 8193, source == B)
            expected = sha256((bytes(range(251))*33)[:8193]).hexdigest()
            self.assertEqual((r["source_sha256"], r["destination_sha256"]), (expected, expected))
            self.assertEqual(r["sender"]["requests"], 66)
            self.assertEqual(r["sender"]["completed"], 65)
            self.assertEqual(r["receiver"]["deliveries"], 65)
            self.assertEqual(r["duplicates"], 1)
            self.assertEqual(r["relay_after_withdrawal"], "POLICY_DENIED")
            for db in (r["sender"], r["receiver"]):
                self.assertEqual(db["sqlite_bytes"] % db["page_size"], 0)

    def test_process_exit_preserves_delivery_and_final_result(self):
        # Abrupt exit after commit, before any journal close or teardown.
        code = """
import os, sys
from pathlib import Path
from bcp.journal import Journal
from bcp.wire import digest
root = Path(sys.argv[1])
raw, msg, ack = map(bytes.fromhex, sys.argv[2:])
sender, receiver = Journal(root/"sender"), Journal(root/"receiver")
sender.remember_request(1, 2, msg, digest(raw), raw)
if receiver.deliver(1, msg, digest(raw)) != "NEW": raise RuntimeError()
sender.receipt(1, 2, msg, digest(raw), 2, ack)
os._exit(47)
"""
        raw = Sender(ID, bytes(127))._chunk(0)
        msg, ack, rh = message_id(raw), ACK.pack(ID, 0), digest(raw)
        proc = subprocess.run([sys.executable, "-B", "-c", code, str(self.root),
                               raw.hex(), msg.hex(), ack.hex()], cwd=ROOT, timeout=20)
        self.assertEqual(proc.returncode, 47)
        with closing(Journal(self.root/"sender")) as sender, closing(Journal(self.root/"receiver")) as receiver:
            self.assertEqual(receiver.deliver(1, msg, rh), "DUPLICATE")
            sender.receipt(1, 2, msg, rh, 2, ack)
            with self.assertRaises(Reject) as changed:
                sender.receipt(1, 2, msg, rh, 2, ack+b"x")
            self.assertEqual(changed.exception.code, "MESSAGE_CONFLICT")
            with self.assertRaises(Reject) as changed:
                receiver.deliver(1, msg, digest(raw+b"x"))
            self.assertEqual(changed.exception.code, "MESSAGE_CONFLICT")
            with self.assertRaises(Reject) as unknown:
                sender.receipt(1, 2, digest(msg), rh, 2, ack)
            self.assertEqual(unknown.exception.code, "UNKNOWN")

    def test_storage_errors_are_local_and_redacted(self):
        for error in (errno.ENOSPC, errno.EDQUOT):
            self.assertEqual(storage_failure(OSError(error, "private")), "disk actor stopped: storage capacity exhausted")
        self.assertEqual(storage_failure(OSError(errno.EIO, "private")), "disk actor stopped: local I/O error")

    def test_local_sqlite_page_limit_stops_new_request(self):
        path = self.root/"limited"
        source = Sender(ID, bytes(128*512))
        with closing(Journal(path)) as journal:
            pages, = journal.db.execute("PRAGMA page_count").fetchone()
            self.assertEqual(journal.db.execute(f"PRAGMA max_page_count={pages}").fetchone(), (pages,))
            for i in range(512):
                raw = source._chunk(i*128)
                msg = message_id(raw)
                try:
                    journal.remember_request(1, 2, msg, digest(raw), raw)
                except sqlite3.Error as err:
                    # SQLite can already have rolled back before the core's
                    # explicit rollback. Preserve the underlying FULL signal.
                    self.assertIn(sqlite3.SQLITE_FULL,
                        (getattr(err, "sqlite_errorcode", None), getattr(err.__context__, "sqlite_errorcode", None)))
                    self.assertEqual(storage_failure(err), "disk actor stopped: storage capacity exhausted")
                    break
            else:
                self.fail("no capacity failure")
            self.assertGreater(i, 0)
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM requests").fetchone(), (i,))
            self.assertIsNone(db.execute("SELECT message FROM requests WHERE message=?", (msg,)).fetchone())
            self.assertEqual(db.execute("SELECT COUNT(*) FROM receipts").fetchone(), (0,))
