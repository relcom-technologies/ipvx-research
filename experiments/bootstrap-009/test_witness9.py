"""Fresh disposable keys. These unit tests do not need device secrets on disk."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from witness9 import HERE, command, digest, journal9, messages, store8
from link_record import challenge, respond
from local_pins import parse


def public(key):
    return key.public_key().public_bytes_raw()


class Witness(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name).resolve()
        self.home, self.log = self.root/"signer", self.root/"external"
        self.cache = self.home/"cache"
        self.init = ["init", self.home, "1", self.log]
        self.pub = command(self.init, b"")
        others = [Ed25519PrivateKey.generate() for _ in range(3)]
        devices = [(Ed25519PrivateKey.generate(), X25519PrivateKey.generate()) for _ in range(4)]
        roster = self.pub+b"".join(map(public, others))
        pins = b"".join(digest(public(a)+public(b)) for a, b in devices)
        local = b"IXP3"+secrets.token_bytes(52)+roster+pins
        profile = parse(local).profile
        enrollment = b""
        for slot, (key, enc) in enumerate(devices, 1):
            q = challenge(slot, profile=profile)
            enrollment += q+respond(slot, q, [public(key).hex(), public(enc).hex()],
                                    key, expected_profile=profile)
        self.base = local+enrollment
        self.initial, _ = messages(local, enrollment, None)
        self.final = {n: messages(local, enrollment, n)[1] for n in (1, 2)}
        self.start = ["initial", self.home, digest(local).hex()]
        self.votes = b"".join(bytes([n])+key.sign(self.initial) for n, key in enumerate(others, 2))
        self.raw = self.base+self.votes

    def choose(self, n, home=None):
        return ["withdraw", home or self.home, str(n), digest(self.final[n]).hex()]

    def refuse(self, args, stdin):
        with self.assertRaises((ValueError, OSError)):
            command(args, stdin)

    def test_require_own_approval_and_all_signatures(self):
        self.refuse(self.choose(1), self.raw)
        self.refuse(["initial", self.home, "0"*64], self.base)
        self.assertFalse((self.log/"initial.bin").exists())
        command(self.start, self.base)
        for raw in (self.base, self.raw[:-65], self.raw+b"!", self.raw+self.votes[:65],
                    self.raw[:-1]+bytes([self.raw[-1]^1])):
            self.refuse(self.choose(1), raw)
        self.refuse([*self.choose(1)[:-1], self.choose(2)[-1]], self.raw)
        self.assertFalse((self.log/"decision.bin").exists())
        self.assertFalse((self.cache/"decision.bin").exists())

    def test_prefix_restored_even_on_initial_retry(self):
        first = command(self.start, self.base)
        second = command(self.choose(1), self.raw)
        for name in ("decision.bin", "initial.bin"):
            (self.cache/name).unlink()
        self.refuse(self.choose(2), self.raw)
        self.assertEqual(first, command(self.start, self.base))
        self.assertTrue((self.cache/"decision.bin").exists())
        self.assertEqual(second, command(self.choose(1), self.raw))
        Ed25519PublicKey.from_public_bytes(self.pub).verify(second[1:], self.final[1])

    def test_loss_of_the_last_decision_file_alone(self):
        command(self.start, self.base)
        reply = command(self.choose(2), self.raw)
        original = (self.cache/"decision.bin").read_bytes()
        (self.cache/"decision.bin").unlink()
        self.refuse(self.choose(1), self.raw)
        self.assertEqual(command(self.choose(2), self.raw), reply)
        self.assertEqual((self.cache/"decision.bin").read_bytes(), original)

    def test_cannot_recommission_or_pick_a_new_journal(self):
        self.refuse(self.init, b"")
        self.refuse(["init", self.root/"other", "1", self.log], b"")
        self.refuse(["init", self.root/"nested", "1", self.root/"nested"/"x"], b"")
        self.refuse([*self.start, self.root/"new"], self.base)
        self.log.rename(self.root/"saved")
        self.refuse(self.start, self.base)
        self.assertFalse(self.log.exists())
        journal9.create(self.log, b"\1"+self.pub+secrets.token_bytes(32))
        self.refuse(self.start, self.base)

    def test_journal_behind_cache_and_conflicting_cache(self):
        command(self.start, self.base)
        backup = self.root/"saved"
        shutil.copytree(self.log, backup)
        copy = self.root/"alternate"
        shutil.copytree(self.home, copy)
        with store8.locked(copy/"cache") as mirror:
            mirror.approve_decision(b"\2"+digest(self.final[2]))
        command(self.choose(1), self.raw)
        self.refuse(self.choose(1, copy), self.raw)
        self.refuse(self.choose(2, copy), self.raw)
        self.log.rename(self.root/"current")
        backup.rename(self.log)
        for n in (1, 2):
            self.refuse(self.choose(n), self.raw)
        self.refuse(self.start, self.base)

    def test_corrupted_or_missing_local_record(self):
        command(self.start, self.base)
        for path in (self.home/"anchor", self.cache/"seed.bin", self.cache/"initial.bin"):
            original = path.read_bytes()
            path.write_bytes(original[:-1])
            self.refuse(self.choose(1), self.raw)
            path.write_bytes(original)
        (self.cache/"seed.bin").unlink()
        self.refuse(self.choose(1), self.raw)
        self.assertFalse((self.log/"decision.bin").exists())

    def test_journal_or_cache_sync_error_blocks_reply(self):
        command(self.start, self.base)
        with patch.object(journal9, "_append", side_effect=OSError("journal")):
            self.refuse(self.choose(1), self.raw)
        self.assertFalse((self.cache/"decision.bin").exists())
        with patch.object(store8, "_append", side_effect=OSError("mirror")):
            self.refuse(self.choose(1), self.raw)
        self.assertTrue((self.log/"decision.bin").is_file())
        self.refuse(self.choose(2), self.raw)
        command(self.choose(1), self.raw)

    def test_competing_processes_share_one_journal(self):
        command(self.start, self.base)
        clone = self.root/"restored"
        shutil.copytree(self.home, clone)
        barrier = threading.Barrier(2, timeout=10)

        def compete(n, home):
            argv = [sys.executable, "-I", "-B", HERE/"witness9.py", *self.choose(n, home)]
            with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as runner:
                try:
                    barrier.wait()
                    out, err = runner.communicate(self.raw, timeout=20)
                    return runner.returncode, out, err
                finally:
                    if runner.poll() is None:
                        runner.kill()

        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(compete, n, h) for n, h in enumerate((self.home, clone), 1)]
            results = [job.result() for job in jobs]
        self.assertEqual(sorted(r[0] for r in results), [0, 1])
        winner = next(n for n, r in enumerate(results, 1) if r[0] == 0)
        self.assertEqual(results[2-winner], (1, b"", b"REJECT\n"))
        for home in (self.home, clone):
            self.refuse(self.choose(3-winner, home), self.raw)
            self.assertEqual(results[winner-1], (0, command(self.choose(winner, home), self.raw), b""))
