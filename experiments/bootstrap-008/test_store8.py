"""Local file, restart and process contention checks for BOOTSTRAP-008."""
import fcntl
from hashlib import sha256
import multiprocessing
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from store8 import create, locked


SEED = b"\x01" + bytes(range(32))
INITIAL = bytes(range(64))
FIRST = b"\x01" + b"a"*32
SECOND = b"\x02" + b"b"*32
REFUSAL = (ValueError, OSError)


def _contend(directory, candidate, pipe):
    with pipe:
        pipe.send("ready")
        with locked(directory) as store:
            before = store.decision
            try:
                store.approve_decision(candidate)
            except REFUSAL:
                pipe.send(("refused", before, store.decision))
            else:
                pipe.send(("approved", before, store.decision))


class StoreTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.directory = self.root/"witness"
        self.seed = self.directory/"seed.bin"
        self.initial = self.directory/"initial.bin"
        self.decision = self.directory/"decision.bin"
        create(self.directory, SEED)

    def invalid(self, directory=None):
        with self.assertRaises(REFUSAL):
            with locked(directory or self.directory):
                self.fail("invalid private state accepted")

    def test_creation_order_and_restart(self):
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        self.assertEqual(list(self.directory.iterdir()), [self.seed])
        with self.assertRaises(REFUSAL):
            create(self.directory, SEED)
        with locked(self.directory) as s:
            self.assertEqual((s.seed, s.initial, s.decision), (SEED, None, None))
            with self.assertRaises(REFUSAL):
                s.approve_decision(FIRST)
            s.approve_initial(INITIAL)
            self.assertEqual(s.initial, INITIAL)
            with self.assertRaises(REFUSAL):
                s.approve_initial(INITIAL)
        with self.assertRaises(REFUSAL):
            s.approve_decision(FIRST)
        with locked(self.directory) as s:
            self.assertEqual((s.initial, s.decision), (INITIAL, None))
            s.approve_decision(FIRST)
            self.assertEqual(s.decision, FIRST)
        with locked(self.directory) as s:
            for candidate in (FIRST, SECOND):
                with self.assertRaises(REFUSAL):
                    s.approve_decision(candidate)
            self.assertEqual((s.seed, s.initial, s.decision), (SEED, INITIAL, FIRST))
        for path, data in ((self.seed, SEED), (self.initial, INITIAL), (self.decision, FIRST)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            domain = b"IPvX/BOOTSTRAP-008/store\0" + path.name.encode("ascii") + b"\0"
            self.assertEqual(path.read_bytes(), data + sha256(domain+data).digest())

    def test_input_boundaries(self):
        self.invalid(42)
        with self.assertRaises(REFUSAL):
            create(None, SEED)
        for bad in (SEED[:-1], SEED+b"x", bytes(33), b"\x05"+SEED[1:], bytearray(SEED)):
            with self.assertRaises(REFUSAL):
                create(self.root/"bad", bad)
            self.assertFalse((self.root/"bad").exists())
        with locked(self.directory) as s:
            for data in (INITIAL[:-1], INITIAL+b"x", None):
                with self.assertRaises(REFUSAL):
                    s.approve_initial(data)
            s.approve_initial(INITIAL)
            for data in (FIRST[:-1], FIRST+b"x", bytes(33), b"\x03"+FIRST[1:]):
                with self.assertRaises(REFUSAL):
                    s.approve_decision(data)
            self.assertFalse(self.decision.exists())

    def test_permissions_links_and_special_files(self):
        self.directory.chmod(0o750)
        self.invalid()
        self.directory.chmod(0o700)
        self.seed.chmod(0o644)
        self.invalid()
        self.seed.chmod(0o600)
        alias = self.root/"alias"
        alias.symlink_to(self.directory)
        self.invalid(alias)
        alias.unlink()
        os.link(self.seed, alias)
        self.invalid()
        alias.unlink()
        self.seed.rename(alias)
        self.seed.symlink_to(alias)
        self.invalid()
        self.seed.unlink()
        os.mkfifo(self.seed, 0o600)
        self.invalid()

    def test_corruption_and_missing_predecessor(self):
        with locked(self.directory) as s:
            s.approve_initial(INITIAL)
            s.approve_decision(FIRST)
        for path in (self.seed, self.initial, self.decision):
            good = path.read_bytes()
            for bad in (b"", good[:-1], good+b"x", good[:-1]+bytes([good[-1]^1]),
                        bytes([good[0]^1])+good[1:]):
                path.write_bytes(bad)
                self.invalid()
            path.write_bytes(good)
        saved = self.decision.read_bytes()
        self.decision.write_bytes(self.seed.read_bytes())
        self.invalid()
        self.decision.write_bytes(saved)
        (self.directory/"extra").touch()
        self.invalid()
        (self.directory/"extra").unlink()
        self.initial.unlink()
        self.invalid()

    def test_torn_write_and_sync_failure(self):
        write = os.write
        with locked(self.directory) as s:
            with patch("store8.os.write", side_effect=lambda fd, data: write(fd, data[:-1])):
                with self.assertRaises(OSError):
                    s.approve_initial(INITIAL)
            self.assertIsNone(s.initial)
            with self.assertRaises(REFUSAL):
                s.approve_initial(INITIAL)
        self.invalid()
        other = self.root/"other"
        with patch("store8.os.fsync", side_effect=OSError("sync failed")):
            with self.assertRaises(OSError):
                create(other, SEED)
        with self.assertRaises(REFUSAL):
            create(other, SEED)

    def test_complete_record_after_failed_sync(self):
        with locked(self.directory) as s:
            s.approve_initial(INITIAL)
            with patch("store8.os.fsync", side_effect=OSError("sync failed")):
                with self.assertRaises(OSError):
                    s.approve_decision(FIRST)
                self.assertIsNone(s.decision)
        with patch("store8.os.fsync", side_effect=OSError("still failing")):
            self.invalid()
        with locked(self.directory) as s:
            self.assertEqual(s.decision, FIRST)
            with self.assertRaises(REFUSAL):
                s.approve_decision(SECOND)

    def test_directory_rechecked_after_lock(self):
        lock = fcntl.flock

        def acquire(fd, operation):
            lock(fd, operation)
            self.directory.chmod(0o755)

        with patch("store8.fcntl.flock", side_effect=acquire):
            self.invalid()

    def test_two_processes_see_one_choice(self):
        ctx = multiprocessing.get_context("spawn")
        processes, readers = [], []
        try:
            with locked(self.directory) as store:
                store.approve_initial(INITIAL)
                for candidate in (FIRST, SECOND):
                    reader, writer = ctx.Pipe(duplex=False)
                    readers.append(reader)
                    worker = ctx.Process(target=_contend, args=(self.directory, candidate, writer))
                    worker.start()
                    processes.append(worker)
                    writer.close()
                for reader in readers:
                    self.assertTrue(reader.poll(10))
                    self.assertEqual(reader.recv(), "ready")
                    self.assertFalse(reader.poll(0.1))
            results = []
            for reader in readers:
                self.assertTrue(reader.poll(10))
                results.append(reader.recv())
            for worker in processes:
                worker.join(10)
                self.assertEqual(worker.exitcode, 0)
            with locked(self.directory) as store:
                winner = store.decision
            self.assertIn(winner, (FIRST, SECOND))
            for candidate, result in zip((FIRST, SECOND), results, strict=True):
                expected = ("approved", None, winner) if candidate == winner else ("refused", winner, winner)
                self.assertEqual(result, expected)
        finally:
            for reader in readers:
                reader.close()
            for worker in processes:
                if worker.is_alive():
                    worker.kill()
                worker.join(5)


if __name__ == "__main__":
    unittest.main()
