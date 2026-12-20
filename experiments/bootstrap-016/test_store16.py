"""Local worker checks. Reopening here is orderly, not a process-death trial."""
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from worker16 import Recovery
from rotation16 import _issue, devices
from query15 import pack_notice, request
from bootstrap import DOMAIN, digest
from timesource13 import _DOMAIN, _body


def private(pair):
    return [k.private_bytes_raw().hex() for k in pair]


def changed(raw):
    return raw[:-1]+bytes([raw[-1] ^ 1])


class Restart(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"node.db"
        self.signers = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.clocks = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.actors, _ = devices()
        self.pair = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
        doc = _issue(1, self.actors, self.signers, self.pair)
        self.frames = {i: bytes.fromhex(row[0]) for i, row in enumerate(doc["updates"], 1)}
        self.frames[4] = bytes.fromhex(doc["fourth"])
        self.ids = {h: digest(DOMAIN+f[22:190]) for h, f in self.frames.items()}
        self.config = dict(local=doc["local"], relay=3, pin=doc["pin"], successor=private(self.pair),
                           actors=[private(self.actors[n]) for n in range(1, 5)],
                           clocks="".join(k.public_key().public_bytes_raw().hex() for k in self.clocks))
        self.w = Recovery(self.path, dict(self.config, initial=[self.frames[h].hex() for h in (1, 2)]))
        self.addCleanup(self.w.ledger.close)

    def call(self, op, tick=None, **args):
        return self.w.call(dict(op=op, tick=self.w.tick if tick is None else tick, **args))

    def reopen(self):
        saved = self.w.check()["ledger"]
        self.w.ledger.close()
        self.w = Recovery(self.path, self.config)
        self.addCleanup(self.w.ledger.close)
        self.assertEqual(self.w.check(), dict(ledger=saved, guard="UNAVAILABLE", interval=None))
        self.assertEqual(self.call("data"), "CLOSED")

    def clock(self, h, low, high=None, expected="ACCEPT"):
        q = bytes.fromhex(self.call("begin"))
        replies = []
        for slot, signer in enumerate(self.clocks, 1):
            body = _body(q[4:36], q, slot, h, self.ids[h], low, low if high is None else high)
            replies.append((body+signer.sign(_DOMAIN+q+body)).hex())
        self.assertEqual(self.call("finish", replies=replies), expected)
        return replies

    def notice(self, h, expected="RAISED"):
        self.assertEqual(self.call("notice", frame=pack_notice(3, self.frames[h]).hex()), expected)

    def reserve_third(self):
        self.notice(3)
        self.clock(3, 4000, 4010)
        self.assertEqual(self.call("reserve"), "RESERVED")

    def install(self, h, expected="INSTALLED"):
        self.assertEqual(self.call("install", frame=self.frames[h].hex()), expected)

    def test_restart_after_reservation_and_exhaustion(self):
        self.reserve_third()
        self.reopen()
        self.assertEqual(self.call("send"), "NO_RESERVATION")
        self.assertEqual(self.call("reserve"), "NO_TIME")
        self.clock(2, 4100, expected="HEAD_REGRESSION")
        self.clock(3, 4259)
        self.assertEqual(self.call("reserve"), "WAIT")
        self.assertEqual(self.call("reserve", 1), "RESERVED")
        self.assertEqual(self.call("send"), request(3, self.ids[3], 2, self.actors[3][0]).hex())
        self.assertEqual(self.call("send"), "NO_RESERVATION")
        self.assertEqual(self.call("reserve", 251), "RESERVED")
        self.assertEqual(self.call("send", 252), "CANCELLED")
        self.reopen()
        self.clock(3, 4800)
        self.assertEqual(self.call("reserve"), "EXHAUSTED")
        self.assertEqual(self.w.ledger.state()["budgets"], [[3, 3, 4760]])
        self.assertEqual(self.call("data"), "CLOSED")

    def test_refetch_uses_new_key_and_existing_budget(self):
        self.reserve_third()
        self.notice(4)
        self.assertEqual(self.call("send"), "NO_RESERVATION")
        self.assertEqual(self.call("reserve"), "NO_TIME")
        self.clock(4, 5000)
        self.assertEqual(self.call("reserve"), "RESERVED")
        self.assertEqual(self.call("send"), request(3, self.ids[3], 2, self.pair[0]).hex())
        with self.assertRaisesRegex(ValueError, "unexpected update height"):
            self.install(4)
        self.install(3, "HISTORY")
        self.assertEqual(self.call("data"), "CLOSED")
        with self.assertRaisesRegex(ValueError, "incomplete state"):
            self.w.ledger.view()
        self.assertEqual(self.call("reserve"), "RESERVED")
        self.assertEqual(self.call("send"), request(3, self.ids[4], 1, self.pair[0]).hex())
        self.reopen()
        self.clock(3, 5010, expected="HEAD_REGRESSION")
        self.install(4)
        self.assertEqual(self.call("data"), "CLOSED")
        self.clock(4, 5020)
        self.assertEqual(self.call("data")["delivered"], "DELIVER")
        self.reopen()
        self.clock(4, 5019, expected="REJECT")
        self.clock(4, 5030)
        self.assertEqual(self.w.ledger.view().nodes[3].epoch, 2)
        self.assertEqual(self.call("data")["denied"], "NO_AUTHORIZED_ROUTE")
        self.assertEqual(self.call("reserve"), "CURRENT")
        self.notice(3, "KNOWN")
        with self.assertRaisesRegex(ValueError, "no pending record"):
            self.install(3)

    def test_time_bounds_and_challenge(self):
        self.notice(3)
        replies = self.clock(3, 3999, 4000)
        self.assertEqual(self.call("reserve"), "OUT_OF_TIME")
        self.reopen()
        self.call("begin")
        self.assertEqual(self.call("finish", replies=replies), "REJECT")
        self.assertEqual(self.call("reserve"), "NO_TIME")
        self.clock(3, 8499, 8500)
        self.assertEqual(self.call("reserve"), "OUT_OF_TIME")
        self.assertEqual(self.w.ledger.state()["budgets"], [[3, 0, 0]])
        self.clock(3, 8499)
        self.assertEqual(self.call("reserve"), "RESERVED")
        self.reopen()
        self.notice(4)
        self.clock(4, 9499)
        self.assertEqual(self.call("reserve"), "RESERVED")
        self.reopen()
        self.assertEqual(self.w.ledger.state()["budgets"], [[3, 2, 9749], [4, 0, 0]])

    def test_notice_and_install_order(self):
        with self.assertRaisesRegex(ValueError, "notice gap"):
            self.notice(4)
        self.notice(3)
        with self.assertRaisesRegex(ValueError, "no pending record"):
            self.install(3)
        self.clock(3, 4000)
        self.assertEqual(self.call("reserve"), "RESERVED")
        with self.assertRaises(ValueError):
            self.call("install", frame=changed(self.frames[3]).hex())
        self.assertEqual(self.w.ledger.state()["installed"], 2)
        self.install(3)
        self.reopen()
        self.clock(3, 4100)
        self.assertEqual(self.call("data")["delivered"], "DELIVER")
        self.assertEqual(self.call("check", 4400)["guard"], "EXPIRED")
        self.assertEqual(self.call("data"), "CLOSED")

    def test_signed_conflict_survives_reopen(self):
        self.reserve_third()
        self.install(3)
        notice = pack_notice(3, self.frames[3])
        body = changed(notice[18:186])
        sigs = b"".join(self.signers[i].sign(DOMAIN+body) for i in (0, 2, 3))
        with self.assertRaisesRegex(ValueError, "registry conflict"):
            self.w.ledger.notice(notice[:18]+body+notice[186:187]+sigs)
        self.w.ledger.close()
        with self.assertRaisesRegex(ValueError, "registry conflict"):
            Recovery(self.path, self.config)

    def test_changed_credentials_or_local_pin(self):
        self.w.ledger.close()
        other = self.actors[3]
        other_pin = digest(b"".join(k.public_key().public_bytes_raw() for k in other)).hex()
        for changes, reason in ((dict(successor=private(other)), "successor credentials"),
                                (dict(successor=private(other), pin=other_pin), "changed policy"),
                                (dict(actors=self.config["actors"][::-1]), "prior credentials"),
                                (dict(relay=4), "commissioning mismatch")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                Recovery(self.path, dict(self.config, **changes))

    def rejected_copy(self, sql, args=()):
        copy = self.path.with_name("copy.db")
        copy.write_bytes(self.path.read_bytes())
        with closing(sqlite3.connect(copy)) as db, db:
            self.assertEqual(db.execute(sql, args).rowcount, 1)
        with self.assertRaises(ValueError):
            Recovery(copy, self.config)

    def test_restore_excludes_impossible_reservations(self):
        self.reserve_third()
        self.notice(4)
        self.clock(4, 5000)
        self.w.ledger.close()
        for sql in (
            "UPDATE meta SET attested=0, identity=X''",
            "UPDATE pulls SET used=2, deadline=4499 WHERE h=3",
            "UPDATE pulls SET deadline=9750 WHERE h=3",
            "UPDATE pulls SET used=1, deadline=5250 WHERE h=4",
        ):
            with self.subTest(sql=sql):
                self.rejected_copy(sql)

    def test_restore_revalidates_saved_history(self):
        self.reserve_third()
        self.install(3)
        self.notice(4)
        self.clock(4, 5000)
        self.assertEqual(self.call("reserve"), "RESERVED")
        self.install(4)
        self.w.ledger.close()
        for sql, args in (
            ("DELETE FROM evidence WHERE height=2", ()),
            ("UPDATE evidence SET frame=? WHERE height=3", (changed(self.frames[3]),)),
            ("UPDATE policy SET fourth=?", (changed(self.frames[4]),)),
            ("UPDATE policy SET target=3", ()),
            ("DELETE FROM pulls WHERE h=3", ()),
            ("UPDATE pulls SET used=4 WHERE h=4", ()),
            ("UPDATE pulls SET used=0,deadline=0 WHERE h=3", ()),
            ("UPDATE pulls SET deadline=5000 WHERE h=4", ()),
            ("UPDATE meta SET identity=? WHERE attested=4", (self.ids[3],)),
        ):
            with self.subTest(sql=sql):
                self.rejected_copy(sql, args)


if __name__ == "__main__":
    unittest.main()
