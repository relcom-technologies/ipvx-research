"""Source and application invariants independent of a running device."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from outbox import Source, advance, command, response

HERE = Path(__file__).resolve().parent
T = 2000000009


def never(_):
    raise AssertionError("a blocked read contacted the port")


class LocalGate(unittest.TestCase):
    def setUp(self):
        rows = json.loads((HERE.parent/"interop-004"/"cases.json").read_bytes())["cases"]
        self.row, self.foreign = rows[1], rows[11]
        self.cert = self.row["events"][1]["proof"]
        self.state = self.row["events"][0]["successor"]
        self.fork = rows[5]["events"][1]["proof"]
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.source = s = Source(root, self.row)
        s.commission(lambda _: response("ACK", "", 0, s.initial, "INITIAL"))

    def test_reference_bytes(self):
        s = self.source
        self.assertEqual(s.initial, "9d1e4be660c3d2427f2a06e1368cf1c6dad2eb2bd4cdf2c472637c49e0c170d1")
        s.enqueue(T, self.cert)
        s.enqueue(T+1, successor=self.state)
        self.assertEqual(s.enqueue(T+2, self.fork),
                         (3, "2f80d9e4ff9b7ff62465b5ec5d3e24a9448bbdd6cb53939748b9c2cb2c9fd015"))
        for index, name in enumerate(("WAIT_STATE", "ACTIVE", "CONFLICT"), 1):
            self.assertEqual(s.probe(never, T+2), response("WAIT_SYNC"))
            def ack(r):
                self.assertEqual((r["seq"], r["now"], r["checked"]), (index, T+index-1, T+2))
                digest = advance(r["tail"], index, r["now"], r["proof"], r["successor"])
                return response("ACK", "", index, digest, name)
            s.deliver(ack, T+2)
        stale = lambda _: response("ACTIVE", self.cert[568:632])
        self.assertEqual(s.probe(stale, T+3), response("REJECT"))

    def test_loss_and_receipt_binding(self):
        s = self.source
        seq, tail = s.enqueue(T, self.cert)
        good = response("ACK", "", seq, tail, "WAIT_STATE")
        requests = []
        for alteration in (dict(seq=True), dict(seq=2), dict(tail=s.initial),
                           dict(head=s.first), dict(extra=1), dict(decision="INITIAL")):
            def bad(request):
                requests.append(request)
                return dict(good, **alteration)
            with self.assertRaises(ValueError):
                s.deliver(bad, T)
            self.assertEqual(s.probe(never, T), response("WAIT_SYNC"))
            s = Source(s.home, self.row)
        self.assertEqual(requests, [command("apply", 1, s.initial, T, self.cert)]*6)
        self.assertEqual(s.deliver(lambda _: good, T+1), good)
        self.assertEqual(s.probe(lambda _: response("WAIT_STATE"), T+1), response("WAIT_STATE"))

    def test_source_exclusion_and_damage(self):
        s = self.source
        with s._lock():
            self.assertEqual(s.probe(never, T), response("WAIT_SYNC"))
        self.assertEqual(Source(s.home, self.foreign).probe(never, T), response("WAIT_SYNC"))
        with closing(sqlite3.connect(s.path)) as db, db:
            db.execute("UPDATE outbox SET checksum=zeroblob(32)")
        self.assertEqual(s.probe(never, T), response("WAIT_SYNC"))
        with self.assertRaises(ValueError):
            s.deliver(never, T)

    def test_bounds_and_time(self):
        s = self.source
        for now, proof, state in ((T-10, self.cert, ""), (T, "", ""), (T, "AA", ""),
                                  (T, "ff"*831, ""), (T, "", "00"*1004), (2**64, "ab", "")):
            with self.assertRaises(ValueError):
                s.enqueue(now, proof, state)
        for i in range(32):
            self.assertEqual(s.enqueue(T, "ff"*830, "00"*1003)[0], i+1)
        with self.assertRaises(ValueError):
            s.enqueue(T, self.cert)
        self.assertEqual(s.probe(never, T), response("WAIT_SYNC"))

    def test_old_head_not_disclosed(self):
        s = self.source
        old = lambda _: response("INITIAL", s.first)
        for bad in (False, 0.0):
            self.assertEqual(s.probe(lambda _: dict(old(None), seq=bad), T-1), response("WAIT_SYNC"))
        self.assertEqual(s.probe(old, T-1), old(None))
        self.assertEqual(s.probe(old, T), response("WAIT_SYNC"))
        self.assertEqual(s.probe(never, T-1), response("REJECT"))
        self.assertEqual(s.probe(never, T, trusted=False), response("REJECT"))
        self.assertEqual(s.probe(lambda _: response("ACTIVE", "01"*32), T), response("WAIT_SYNC"))

    def test_preserved_observations(self):
        raw = (HERE/"evidence"/"results.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "be892a64765e22b2260a6e6b2862f1c31c3f19447849ba580646f1a84369af94")
        data = json.loads(raw)
        rows = data["receivers"]
        self.assertEqual(len(rows), 32)
        self.assertEqual({(r["slot"], r["action"], r["stage"]) for r in rows},
                         {(n, a, b) for n in range(1, 5)
                          for a in ("target", "install", "conflict", "clock")
                          for b in ("before", "after")})
        for row in rows:
            self.assertEqual(row["blocked"], response("WAIT_SYNC"))
            self.assertEqual(row["dropped"], row["saved"])
            self.assertEqual(row["saved"]["head"], "")
            if row["action"] == "conflict":
                self.assertEqual(row["probe"], response("REJECT"))
        self.assertEqual([r["ack"]["decision"] for r in data["deadline"]], ["EXPIRED", "ACTIVE"])
        self.assertEqual([r["exit"] for r in data["source_loss"]], [75, 76])
        self.assertTrue(all(r["probe"] == response("REJECT") for r in data["source_loss"]))
