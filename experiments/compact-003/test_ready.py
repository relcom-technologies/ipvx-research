"""Exercise the readiness boundary with real public fixture sessions and keys."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest

from negotiate import Port, DOMAIN, LIMIT
from bcp import build
from bcp.wire import Reject, decode, digest, ethernet

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tests" / "bcp"))
from fixtures import BY_ID, MONO, NOW, PROFILE, core_for, encryption, signing


def pair(v, enabled=(True, True)):
    raw = bytes.fromhex(v["ethernet_hex"])
    f = decode(raw[14:], PROFILE).fields
    a, b = signing(f["sender"]), signing(f["next"])
    return (Port(PROFILE, f["session"], raw[6:12], raw[:6], b.public_key(), a, enabled=enabled[0]),
            Port(PROFILE, f["session"], raw[:6], raw[6:12], a.public_key(), b, enabled=enabled[1]))


def admission(core):
    def admit(raw):
        return core.receive(raw, monotonic=MONO, now=NOW, clock_trusted=True)
    return admit


def examples():
    rows = []
    for name, v in BY_ID.items():
        if not name.startswith("V") or decode(bytes.fromhex(v["bcp_hex"]), PROFILE).kind not in (5, 6):
            continue
        tx, rx = pair(v)
        raw = bytes.fromhex(v["ethernet_hex"])
        core = core_for(v)
        try:
            decision, ack = rx.receive(tx.send(raw, 0), 0, admission(core))
            if not tx.accept(ack, 999):
                raise ValueError("unverified readiness")
            f = decision.frame.fields
            rows.append(dict(name=name, seed=raw.hex(), peer=core.state.key(f["next"]).hex(),
                             ready=ack.hex()))
        finally:
            core.journal.close()
    return dict(profile=PROFILE.hex(), examples=rows)


class Readiness(unittest.TestCase):
    def setUp(self):
        self.v = BY_ID["V06-DATA-A-R"]
        self.raw = bytes.fromhex(self.v["ethernet_hex"])
        self.core = core_for(self.v)
        self.addCleanup(self.core.journal.close)
        self.admit = admission(self.core)
        self.tx, self.rx = pair(self.v)
        self.tag = self.rx.context(self.raw, False).identity

    def fresh(self, sequence=2):
        f = decode(self.raw[14:], PROFILE).fields
        s = self.core.state.packet
        marker = bytes([sequence])
        p = build.packet(PROFILE, 5, s.checkpoint, s.nodes[1], s.nodes[2], s.connections[f["rule"]],
                         digest(b"next"+marker), digest(b"packet"+marker), marker, f["path"], f["edges"],
                         f["session"], sequence, 0, signing(1), signing(1),
                         encryption(2).public_key(), issued=NOW, expires=NOW+60)
        return ethernet(self.raw[:6], self.raw[6:12], p.encode())

    def setup_seed(self):
        seed = self.tx.send(self.raw, 0)
        self.assertEqual(self.raw, seed)
        result, ack = self.rx.receive(seed, 0, self.admit)
        self.assertEqual(result.action, "FORWARD")
        return ack

    def test_published_examples(self):
        rows = examples()
        self.assertEqual(len(rows["examples"]), 7)
        self.assertEqual(json.loads((HERE/"examples.json").read_bytes()), rows)

    def test_binding_and_deadlines(self):
        ack = self.setup_seed()
        self.assertEqual(len(ack), 132)
        self.assertEqual(ack[:68], b"IXA1"+self.tag+digest(self.raw))
        for bad in (ack[:-1], ack+b"x", ack[1:]+b"x", ack[:4]+bytes(32)+ack[36:],
                    ack[:36]+bytes(32)+ack[68:], ack[:68]+signing(1).sign(DOMAIN+ack[:68]),
                    ack[:68]+signing(3).sign(ack[:68])):
            self.assertFalse(self.tx.accept(bad, 0))
        second = self.fresh()
        self.assertEqual(self.tx.send(second, 998), second)
        self.assertTrue(self.tx.accept(ack, 999))
        self.assertFalse(self.tx.accept(ack, 999))
        raw = self.fresh(3)
        encoded = self.tx.send(raw, 1000)
        self.assertEqual(encoded[14:18], b"IXC1")
        self.assertEqual(self.tx.send(raw, 1000, force_full=True), raw)
        decision, reply = self.rx.receive(encoded, 1000, self.admit)
        self.assertEqual((decision.frame.encode(), reply), (raw[14:], None))
        with self.assertRaisesRegex(Reject, "SESSION_REPLAY"):
            self.rx.receive(encoded, 1001, self.admit)
        self.assertEqual(self.tx.send(raw, 300000), raw)
        with self.assertRaisesRegex(Reject, "EXPIRED"):
            self.rx.receive(encoded, 300000, self.admit)
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.tx.accept(ack, 299999)

    def test_missing_late_wrong_seed_and_replaced_session(self):
        ack = self.setup_seed()
        other, _ = pair(self.v)
        next_frame = self.fresh()
        other.send(next_frame, 0)
        self.assertFalse(other.accept(ack, 0))
        self.assertFalse(self.tx.accept(ack, 1000))
        self.assertEqual(self.tx.send(next_frame, 1000), next_frame)
        decision, reply = self.rx.receive(next_frame, 1000, self.admit)
        self.assertEqual((decision.action, reply), ("FORWARD", None))
        self.tx.close()
        self.assertFalse(self.tx.accept(ack, 1000))
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.tx.send(next_frame, 1000)
        other = Port(PROFILE, digest(b"new"), self.raw[6:12], self.raw[:6],
                     signing(3).public_key(), signing(1))
        self.assertFalse(other.accept(ack, 0))
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            other.send(next_frame, 0)

    def test_signature_budget_and_capacity(self):
        ack = self.setup_seed()
        for i in range(10):
            self.assertFalse(self.tx.accept(ack[:68]+bytes(64), i))
        self.assertFalse(self.tx.accept(ack, 10))
        self.assertEqual(self.tx.tx[self.tag].attempts, 3)
        tx, rx = pair(self.v)
        tx.tx = {digest(bytes([i])):None for i in range(LIMIT)}
        rx.rx = dict(tx.tx)
        second = self.fresh()
        self.assertEqual(tx.send(second, 1), second)
        decision, reply = rx.receive(second, 1, self.admit)
        self.assertEqual((decision.action, reply, len(tx.tx), len(rx.rx)), ("FORWARD", None, 64, 64))

    def test_loss_of_first_seed_and_reordered_setup(self):
        self.tx.send(self.raw, 0)
        second = self.tx.send(self.fresh(), 1)
        decision, ack = self.rx.receive(second, 2, self.admit)
        self.assertEqual(decision.action, "FORWARD")
        self.assertFalse(self.tx.accept(ack, 3))
        with self.assertRaisesRegex(Reject, "SESSION_REPLAY"):
            self.rx.receive(self.raw, 4, self.admit)
        third = self.fresh(3)
        self.assertEqual(self.tx.send(third, 5), third)
        self.assertIsNone(self.rx.receive(third, 6, self.admit)[1])

    def test_legacy_and_lost_ready(self):
        for a,b in ((False,False), (True,False), (False,True), (True,True)):
            tx, rx = pair(self.v, (a,b))
            core = core_for(self.v)
            self.addCleanup(core.journal.close)
            for i, raw in enumerate((self.raw, self.fresh())):
                wire = tx.send(raw, i)
                self.assertEqual(wire, raw)
                decision, ack = rx.receive(wire, i, admission(core))
                self.assertEqual((decision.action, ack is not None), ("FORWARD", b and i==0))
                if ack and not a:
                    self.assertFalse(tx.accept(ack, i))

    def test_no_ack_for_bad_data_and_withdrawal_after_ready(self):
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.rx.receive(self.raw, 0, lambda frame: False)
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.rx.receive(self.raw[:-1]+bytes([self.raw[-1]^1]), 0, self.admit)
        self.assertFalse(self.rx.rx)
        self.assertTrue(self.tx.accept(self.setup_seed(), 1))
        short = self.tx.send(self.fresh(), 2)
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.rx.receive(bytes(6)+short[6:], 2, self.admit)
        view = self.core.state
        cp = replace(view.latest.checkpoint, number=view.latest.checkpoint.number+1,
                     block_hash=digest(b"next"), state_root=digest(b"withdrawn"))
        self.core.state = replace(view, latest=replace(view.latest, checkpoint=cp, connections={}))
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.rx.receive(short, 3, self.admit)
        self.rx.close()
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.rx.receive(short, 4, self.admit)
