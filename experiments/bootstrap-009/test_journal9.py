"""Storage and restart checks for one disposable BOOTSTRAP-009 journal."""
from hashlib import sha256
import multiprocessing
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from journal9 import create, locked


IDENTITY = b"\x02" + bytes(range(64))
BINDING = b"p" * 32 + b"h" * 32
CHOICE = b"\x01" + b"a" * 32
OTHER = b"\x02" + b"b" * 32
FAIL = (ValueError, OSError)


def _waiter(path, reply):
    reply.send("ready")
    with locked(path, IDENTITY) as journal:
        reply.send((journal.initial, journal.decision))
    reply.close()


class Journal(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.home / "journal"
        create(self.path, IDENTITY)
        self.files = tuple(self.path / name for name in
                           ("identity.bin", "initial.bin", "decision.bin"))

    def reject(self, path=None, identity=IDENTITY):
        with self.assertRaises(FAIL):
            with locked(self.path if path is None else path, identity):
                self.fail("unexpectedly opened journal")

    def complete(self):
        with locked(self.path, IDENTITY) as j:
            j.approve_initial(BINDING)
            j.approve_decision(CHOICE)

    def test_exact_format_and_transition_order(self):
        with self.assertRaises(FileExistsError):
            create(self.path, IDENTITY)
        with locked(self.path, IDENTITY) as j:
            self.assertEqual((j.initial, j.decision), (None, None))
            with self.assertRaises(ValueError):
                j.approve_decision(CHOICE)
            j.approve_initial(BINDING)
            self.assertEqual((j.initial, j.decision), (BINDING, None))
        with self.assertRaises(ValueError):
            j.approve_decision(CHOICE)
        with locked(self.path, IDENTITY) as j:
            with self.assertRaises(ValueError):
                j.approve_initial(BINDING)
            j.approve_decision(CHOICE)
        with locked(self.path, IDENTITY) as j:
            self.assertEqual((j.initial, j.decision), (BINDING, CHOICE))
            for choice in (CHOICE, OTHER):
                with self.assertRaises(ValueError):
                    j.approve_decision(choice)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o700)
        prior = bytes(32)
        for index, value in enumerate((IDENTITY, BINDING, CHOICE)):
            record = b"IXJ9" + bytes((index, len(value))) + prior + value
            prior = sha256(b"IPvX/BOOTSTRAP-009/journal\0" + record).digest()
            self.assertEqual(stat.S_IMODE(self.files[index].stat().st_mode), 0o600)
            self.assertEqual(self.files[index].read_bytes(), record + prior)

    def test_bad_arguments_no_mutation(self):
        other = self.home / "other"
        for bad in (None, IDENTITY[:-1], IDENTITY+b"x", bytearray(IDENTITY),
                    bytes(65), b"\x05" + IDENTITY[1:]):
            with self.assertRaises(ValueError):
                create(other, bad)
            self.assertFalse(other.exists())
            self.reject(identity=bad)
        with locked(self.path, IDENTITY) as j:
            for bad in (None, BINDING[:-1], BINDING+b"x", bytearray(BINDING)):
                with self.assertRaises(ValueError):
                    j.approve_initial(bad)
            self.assertFalse(self.files[1].exists())
            j.approve_initial(BINDING)
            for bad in (None, CHOICE[:-1], CHOICE+b"x", bytearray(CHOICE),
                        bytes(33), b"\x03"+CHOICE[1:]):
                with self.assertRaises(ValueError):
                    j.approve_decision(bad)
            self.assertFalse(self.files[2].exists())

    def test_wrong_identity_and_chain_splices(self):
        self.complete()
        for pos in (0, 1, 33):
            other = IDENTITY[:pos] + bytes([IDENTITY[pos] ^ 1]) + IDENTITY[pos+1:]
            self.reject(identity=other)
        # Each foreign file has a valid checksum and the expected payload.
        for index in (1, 2):
            other = self.home / str(index)
            identity = IDENTITY if index == 2 else IDENTITY[:-1] + b"!"
            create(other, identity)
            with locked(other, identity) as j:
                j.approve_initial(BINDING if index == 1 else BINDING[::-1])
                j.approve_decision(CHOICE)
            file = self.files[index]
            original = file.read_bytes()
            file.write_bytes((other / file.name).read_bytes())
            self.reject()
            file.write_bytes(original)

    def test_missing_gap_damaged_and_extra_files(self):
        self.reject(self.home / "absent")
        self.assertFalse((self.home / "absent").exists())
        self.files[0].unlink()
        self.reject()
        self.assertEqual(list(self.path.iterdir()), [])
        self.path.rmdir()
        create(self.path, IDENTITY)
        self.complete()
        for file in self.files:
            original = file.read_bytes()
            for bad in (b"", original[:-1], original+b"x", b"?" + original[1:],
                        original[:-1]+bytes([original[-1] ^ 1])):
                file.write_bytes(bad)
                self.reject()
            file.write_bytes(original)
        extra = self.path / "extra"
        extra.touch()
        self.reject()
        extra.unlink()
        self.files[1].unlink()
        self.reject()

    def test_links_permissions_and_special_files(self):
        alias = self.home / "alias"
        alias.symlink_to(self.path)
        self.reject(alias)
        alias.unlink()
        self.path.chmod(0o750)
        self.reject()
        self.path.chmod(0o700)
        file = self.files[0]
        file.chmod(0o644)
        self.reject()
        file.chmod(0o600)
        os.link(file, alias)
        self.reject()
        file.unlink()
        file.symlink_to(alias)
        self.reject()
        file.unlink()
        os.mkfifo(file, 0o600)
        self.reject()

    def test_renamed_directory_and_replaced_record(self):
        with locked(self.path, IDENTITY) as j:
            self.path.rename(self.home / "moved")
            create(self.path, IDENTITY)
            with self.assertRaises(ValueError):
                j.approve_initial(BINDING)
        with locked(self.path, IDENTITY) as j:
            self.files[0].write_bytes(b"")
            with self.assertRaises(ValueError):
                j.approve_initial(BINDING)
            self.assertFalse(self.files[1].exists())

    def test_torn_write_is_preserved(self):
        write = os.write
        with locked(self.path, IDENTITY) as j:
            j.approve_initial(BINDING)
            with patch("journal9.os.write", side_effect=lambda fd, data: write(fd, data[:-1])):
                with self.assertRaises(OSError):
                    j.approve_decision(CHOICE)
            self.assertIsNone(j.decision)
            with self.assertRaises(ValueError):
                j.approve_decision(OTHER)
        self.reject()
        self.assertTrue(self.files[2].exists())

    def test_sync_failure_and_reopen(self):
        sync = os.fsync
        for is_dir in (False, True):
            path = self.home / str(is_dir)
            create(path, IDENTITY)

            def fail(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode) == is_dir:
                    raise OSError("test sync")
                sync(fd)

            with locked(path, IDENTITY) as j:
                j.approve_initial(BINDING)
                with patch("journal9.os.fsync", side_effect=fail):
                    with self.assertRaises(OSError):
                        j.approve_decision(CHOICE)
                self.assertIsNone(j.decision)
            with patch("journal9.os.fsync", side_effect=fail):
                self.reject(path)
            with locked(path, IDENTITY) as j:
                self.assertEqual(j.decision, CHOICE)
                with self.assertRaises(ValueError):
                    j.approve_decision(OTHER)

    def test_process_waits_and_reloads_after_lock(self):
        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        proc = ctx.Process(target=_waiter, args=(self.path, writer))
        try:
            with locked(self.path, IDENTITY) as j:
                proc.start()
                writer.close()
                self.assertTrue(reader.poll(10))
                self.assertEqual(reader.recv(), "ready")
                self.assertFalse(reader.poll(0.1))
                j.approve_initial(BINDING)
                j.approve_decision(CHOICE)
            self.assertTrue(reader.poll(10))
            self.assertEqual(reader.recv(), (BINDING, CHOICE))
            proc.join(10)
            self.assertEqual(proc.exitcode, 0)
        finally:
            if proc.is_alive():
                proc.kill()
                proc.join(5)


if __name__ == "__main__":
    unittest.main()
