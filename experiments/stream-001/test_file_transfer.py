from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from file_exercise import exercise
from file_transfer import FileReceiver, FileSender, PAGE
from transfer import CHUNK, MAX, Receiver, Sender

ID = b"public stream 01"


class FileTests(unittest.TestCase):
    def test_published_accounting(self):
        run = json.loads(Path(__file__).with_name("file-result.json").read_bytes())
        self.assertEqual((run["layer"], run["network"], run["encrypted"]), ("STREAM-001", False, False))
        self.assertEqual(run["bytes"], MAX)
        self.assertEqual(run["records"]*CHUNK, MAX)
        self.assertEqual((run["lost_data"], run["lost_ack"]), (1, 1))
        self.assertEqual(run["attempts"], run["records"]+2)
        self.assertEqual(run["page_bytes"], PAGE)
        self.assertEqual(run["index_bytes"], ((MAX+PAGE-1)//PAGE)*32)
        self.assertEqual((run["max_flight"], run["max_pending"]), (8, 7))
        self.assertEqual(run["source_sha256"], run["saved_sha256"])
        self.assertEqual(run["saved_sha256"], "92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e")

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root/"in"
        self.target = self.root/"out"

    def sender(self, data):
        self.source.write_bytes(data)
        return FileSender(ID, self.enterContext(self.source.open("rb")))

    def receiver(self, sender):
        return FileReceiver(*sender.manifest, target=self.target)

    def test_identical_records_and_acknowledgements(self):
        data = bytes(range(251))*300
        disk = self.sender(data)
        ram = Sender(ID, data)
        self.assertEqual(disk.manifest, ram.manifest)
        memory = Receiver(*ram.manifest)
        with self.receiver(ram) as saved:
            for pos in range(0, len(data), CHUNK):
                self.assertFalse(self.target.exists())
                raw = disk._chunk(pos)
                self.assertEqual(raw, ram._chunk(pos))
                self.assertEqual(saved.accept(raw), memory.accept(raw))
                self.assertEqual(saved.accept(raw), memory.accept(raw))
            self.assertEqual(saved.result().read_bytes(), memory.result())
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(self.root.iterdir()), {self.source, self.target})
        with self.assertRaisesRegex(ValueError, "closed"):
            saved.accept(raw)

    def test_close_cleans_unfinished_prefix_and_rejects_conflict(self):
        sender = Sender(ID, bytes(300))
        with self.receiver(sender) as saved:
            first = sender._chunk(0)
            saved.accept(first)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                saved.accept(first[:-1]+b"x")
            with self.assertRaisesRegex(ValueError, "failed"):
                saved.accept(first)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_incomplete_and_bad_manifest(self):
        sender = Sender(ID, bytes(200))
        with self.receiver(sender) as saved:
            saved.accept(sender._chunk(CHUNK))
            with self.assertRaisesRegex(ValueError, "incomplete"):
                saved.result()
        with self.assertRaisesRegex(ValueError, "manifest"):
            FileReceiver(ID, MAX+1, bytes(32), target=self.target)
        with self.receiver(sender) as saved:
            with self.assertRaisesRegex(ValueError, "wrong stream"):
                saved.accept(Sender(ID, bytes(201))._chunk(0))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_source_change_on_first_read_or_retry(self):
        sender = self.sender(bytes(PAGE+1))
        first = sender._chunk(0)
        self.source.write_bytes(b"x"+bytes(PAGE))
        self.assertEqual(sender._chunk(0), first)
        sender._chunk(PAGE)
        with self.assertRaisesRegex(ValueError, "source changed"):
            sender.poll(0)
        with self.assertRaisesRegex(ValueError, "failed"):
            sender.poll(1)

    def test_private_parent(self):
        self.root.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "private"):
            self.receiver(Sender(ID, b"z"))

    def test_no_overwrite_even_on_race_or_dangling_symlink(self):
        sender = Sender(ID, b"new")
        with self.receiver(sender) as saved:
            self.target.write_bytes(b"old")
            with self.assertRaises(FileExistsError):
                saved.accept(sender._chunk(0))
            self.assertFalse(saved.complete)
        self.assertEqual(self.target.read_bytes(), b"old")
        self.target = self.root/"dangling"
        self.target.symlink_to(self.source)
        with self.receiver(sender) as saved:
            with self.assertRaises(FileExistsError):
                saved.accept(sender._chunk(0))
        self.assertTrue(self.target.is_symlink())
        self.assertFalse(self.source.exists())

    def test_corruption_after_write_before_publish(self):
        sender = Sender(ID, bytes(129))
        with self.receiver(sender) as saved:
            saved.accept(sender._chunk(0))
            saved._data.file.flush()
            os.pwrite(saved._data.file.fileno(), b"x", 0)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                saved.accept(sender._chunk(CHUNK))
            self.assertFalse(saved.complete)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_sync_never_acknowledges_finish(self):
        sender = Sender(ID, b"z")
        for post_link in (False, True):
            with self.receiver(sender) as saved:
                actions = [None, OSError()] if post_link else [OSError()]
                with patch("os.fsync", side_effect=actions), self.assertRaises(OSError):
                    saved.accept(sender._chunk(0))
                self.assertTrue(saved.failed)
                self.assertFalse(saved.complete)
            self.assertEqual(self.target.exists(), post_link)
        self.assertEqual(self.target.read_bytes(), b"z")

    def test_loss_pause_and_reorder_across_pages(self):
        size = 2*PAGE+1
        report = exercise(size)
        digest = sha256((bytes(range(251))*1000)[:size]).hexdigest()
        self.assertEqual(report["saved_sha256"], digest)
        self.assertEqual(report["source_sha256"], digest)
        self.assertEqual(report["attempts"], 1027)
        self.assertEqual(report["max_pending"], 7)
        self.assertEqual(report["max_flight"], 8)
        self.assertEqual(report["index_bytes"], 96)
