"""Protocol, disk and fault-boundary regression tests. No external interfaces."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest

from exercise_restart import A, B, PHASES, run
from actor import Actor, Ed25519PrivateKey, RX
from network import EPOCH, START, issue, registry
from bcp.wire import Reject
from bcp.journal import Journal
from durable import Cursor, DurableReceiver, DurableSender
from transfer import ACK, CHUNK, Sender, digest, message_id

IDENTITY = b"public stream 01"
KEY = b"k"*32
PIN = b"p"*32


class DurableTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.enterContext(closing(Journal(self.home/"messages.db")))
        self.data = bytes(range(251))*5
        self.source = Sender(IDENTITY, self.data)
        self.file = self.home/"input"
        self.file.write_bytes(self.data)

    def cursor(self, *, role="rx", key=KEY, pin=PIN, source=A, destination=B):
        return Cursor(self.db, key, pin, source, destination, role)

    def first(self):
        return DurableReceiver(self.cursor(), self.home, self.source.manifest)

    def reopen(self, **kw):
        return DurableReceiver(self.cursor(**kw), self.home)

    def send(self, output, pos):
        raw = self.source._chunk(pos)
        self.db.deliver(A, message_id(raw), digest(raw))
        return output.accept(raw)

    def sender(self, create=False):
        file = self.enterContext(self.file.open("rb"))
        return DurableSender(self.cursor(role="tx"), file, IDENTITY if create else None)

    def test_selective_repeat_over_a_gap_after_restart(self):
        with closing(self.first()) as root:
            self.send(root, 0)
            for i in range(8, 1, -1):
                self.send(root, i*CHUNK)
        with closing(self.reopen()) as output:
            self.assertEqual(len(output.pending), 7)
            self.assertEqual(self.send(output, 0), ACK.pack(IDENTITY, 0))
            self.send(output, CHUNK)
            self.assertEqual(len(output._data), 9*CHUNK)
            self.assertFalse(output.pending)
            self.send(output, 9*CHUNK)
        with closing(self.reopen()) as output:
            self.assertTrue(output.complete)
            self.assertEqual(output.result().read_bytes(), self.data)
            self.assertEqual(self.send(output, CHUNK), ACK.pack(IDENTITY, CHUNK))
            self.assertEqual(self.db.db.execute("SELECT COUNT(*) FROM deliveries").fetchone(), (10,))

    def test_no_local_ack_for_an_unrecorded_delivery(self):
        with closing(self.first()) as output:
            with self.assertRaisesRegex(ValueError, "missing BCP delivery"):
                output.accept(self.source._chunk(0))
            self.assertTrue(output.failed)

    def test_trust_or_role_substitution(self):
        with closing(self.first()) as output:
            self.send(output, 0)
        for changes in (dict(source=3), dict(destination=3), dict(pin=b"x"*32),
                        dict(key=b"w"*32), dict(role="tx")):
            with self.assertRaisesRegex(ValueError, "invalid cursor"):
                self.reopen(**changes)
        self.db.db.execute("UPDATE stream SET payload=x'7B7D'")
        with self.assertRaisesRegex(ValueError, "invalid cursor"):
            self.reopen()

    def test_corrupt_file_and_missing_delivery(self):
        with closing(self.first()) as output:
            self.send(output, 0)
        stage = self.home/"receiving"
        stage.write_bytes(bytes(CHUNK))
        with self.assertRaisesRegex(ValueError, "missing BCP delivery"):
            self.reopen()
        stage.write_bytes(self.data[:CHUNK])
        self.db.db.execute("DELETE FROM deliveries")
        with self.assertRaisesRegex(ValueError, "missing BCP delivery"):
            self.reopen()
        self.assertFalse((self.home/"output").exists())

    def test_short_file_and_excess_uncommitted_suffix(self):
        with closing(self.first()) as output:
            self.send(output, 0)
        for count in (CHUNK-1, 9*CHUNK+1):
            (self.home/"receiving").write_bytes(self.data[:count])
            with self.assertRaisesRegex(ValueError, "stage size"):
                self.reopen()

    def test_target_is_never_replaced_on_recovery(self):
        with closing(self.first()) as output:
            for i in range(0, len(self.data), CHUNK):
                self.send(output, i)
        target = self.home/"output"
        target.rename(self.home/"saved")
        target.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "target collision"):
            self.reopen()
        self.assertEqual(target.read_bytes(), b"other")

    def test_attempt_reservation_and_clock_survive_restart(self):
        original = self.sender(create=True).poll(0)
        for t in (1000, 3000):
            sender = self.sender()
            self.assertFalse(sender.poll(t-1))
            self.assertEqual(sender.poll(t), original)
        with self.assertRaisesRegex(ValueError, "clock"):
            self.sender().poll(2999)
        for t in (7000, 9999):
            with self.assertRaises(TimeoutError):
                self.sender().poll(t)

    def test_unsent_source_mutation_is_not_adopted(self):
        self.sender(create=True).poll(0)
        self.file.write_bytes(bytes(len(self.data)))
        with self.assertRaisesRegex(ValueError, "source changed"):
            self.sender()

    def acknowledge(self, sender, raw, pos):
        msg, rh, result = message_id(raw), digest(raw), ACK.pack(IDENTITY, pos)
        self.db.remember_request(A, B, msg, rh, raw)
        self.db.receipt(A, B, msg, rh, 2, result)
        sender.receipt(msg, result)

    def test_sender_keeps_verified_out_of_order_ack_and_checks_result(self):
        sender = self.sender(create=True)
        self.acknowledge(sender, sender.poll(0)[0], 0)
        first, second = sender.poll(1)
        self.acknowledge(sender, second, 2*CHUNK)
        sender = self.sender()
        self.assertEqual(sender.acked, {2*CHUNK})
        self.assertEqual(sender.poll(1001), [first])
        self.acknowledge(sender, first, CHUNK)
        self.assertEqual(self.sender().base, 3*CHUNK)
        self.db.db.execute("UPDATE receipts SET result=zeroblob(32)")
        with self.assertRaisesRegex(ValueError, "missing BCP receipt"):
            self.sender()

    def test_no_sender_ack_without_receipt(self):
        sender = self.sender(create=True)
        raw, = sender.poll(0)
        with self.assertRaisesRegex(ValueError, "missing BCP receipt"):
            sender.receipt(message_id(raw), ACK.pack(IDENTITY, 0))
        self.assertEqual(self.sender().base, 0)


class ReopenTrust(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.material = secrets.token_bytes(96)
        self.witness = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.keys = [k.public_key().public_bytes_raw().hex() for k in self.witness]
        with closing(Actor(A, self.home, A, self.material, reopen=False)) as node:
            self.data = [node.public()]+[[secrets.token_hex(32) for _ in range(2)] for n in range(3)]
            self.initial, self.pin = issue(self.witness, registry(self.data), 1, EPOCH, START)
            node.run("install", 0, bundle=self.initial, keys=self.keys, name="two.lab")
            node.run("start", 0, size=8193)

    def restore(self, bundle, *, keys=None, material=None):
        with closing(Actor(A, self.home, A, material or self.material, reopen=True)) as node:
            return node.run("install", 1000, bundle=bundle, keys=keys or self.keys, name="two.lab")

    def test_withdrawal_while_offline_prevents_resume_and_rollback(self):
        tip, _ = issue(self.witness, registry(self.data, [A,B]), 2, EPOCH+1, self.pin)
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.restore(tip)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.restore(self.initial)
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.restore(tip)

    def test_fresh_checkpoint_cannot_substitute_a_different_sender_or_root(self):
        with self.assertRaisesRegex(ValueError, "pins"):
            self.restore(self.initial, keys=list(reversed(self.keys)))
        with self.assertRaisesRegex(Reject, "KEY_REVOKED"):
            self.restore(self.initial, material=secrets.token_bytes(96))
        altered = self.material[:64]+secrets.token_bytes(32)
        with self.assertRaisesRegex(ValueError, "invalid cursor"):
            self.restore(self.initial, material=altered)
        self.assertTrue(self.restore(self.initial)["empty_sessions"])

    def test_journal_loss_never_reprovisions(self):
        (self.home/"messages.db").rename(self.home/"lost")
        with self.assertRaises(sqlite3.Error):
            self.restore(self.initial)
        self.assertFalse((self.home/"messages.db").exists())


class Faults(unittest.TestCase):
    def test_published_runs(self):
        report = json.loads(Path(__file__).with_name("result.json").read_bytes())
        expected = [(p,n,8193) for p in PHASES for n in (A,B)]
        expected.extend([("after-sync", A, 1000000), ("after-receipt", B, 1000000)])
        self.assertEqual(len(report["cases"]), len(expected))
        for row, item in zip(report["cases"], expected, strict=True):
            self.assertEqual((row["phase"], row["source"], row["bytes"]), item)
            self.assertEqual({row["source"], row["destination"]}, {A,B})
            self.assertEqual(row["stopped"], row["destination"] if row["phase"] in RX else row["source"])
            self.assertEqual(row["reopened"]["resolved"], B if row["stopped"] == A else A)
            check_result(self, row)

    def test_exit_boundaries_both_directions(self):
        for phase in PHASES:
            for source in (A, B):
                with self.subTest(phase=phase, source=source):
                    result = run(phase, source=source)
                    check_result(self, result)


def check_result(case, result):
    count = result["chunks"]
    size = result["bytes"]
    case.assertIn(size, (8193, 1000000))
    case.assertEqual(count, (size+127)//128)
    case.assertEqual(result["saved"], result["original"])
    case.assertEqual(result["saved"], sha256((bytes(range(251))*(size//251+1))[:size]).hexdigest())
    case.assertEqual(result["receiver"]["deliveries"], count)
    case.assertEqual(result["sender"]["requests"], count+1)
    case.assertEqual(result["sender"]["completed"], count)
    case.assertEqual(result["sender"]["receipts"], count)
    phase = result["phase"]
    recovered = result["reopened"]
    case.assertTrue(recovered["empty_sessions"])
    case.assertEqual(recovered["old_session"], "AUTH_FAILED")
    case.assertEqual(result["refused"], "POLICY_DENIED")
    case.assertEqual(result["no_path"], "NO_AUTHORIZED_ROUTE")
    case.assertNotEqual(recovered["digest"], result["checkpoint_after_withdrawal"])
    incomplete = phase in ("after-delivery", "after-sync", "during-commit", "after-receipt")
    at = 36 if size == 8193 else 3908
    if phase in ("before-link", "after-link"):
        at = count
    case.assertEqual(recovered["prefix"], min(size, (at-int(incomplete))*CHUNK))
    if phase in ("after-reserve", "sender-commit"):
        case.assertEqual(recovered["outstanding"], 8 if phase == "after-reserve" else 0)
        case.assertIsNone(result["lost"])
        case.assertIsNone(result["retry"])
        case.assertEqual(result["emitted"], count)
    else:
        case.assertEqual(result["emitted"], count+1)
        case.assertEqual(result["retry"]["message"], result["lost"]["message"])
        case.assertNotEqual(result["retry"]["packet"], result["lost"]["packet"])
    case.assertEqual(result["via_alternate"], result["emitted"]-at)
