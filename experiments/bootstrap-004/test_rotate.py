from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from generate import EPOCH, cases, flip, seed, transition
from fresh import make
from rotate import rotate
from store import Decision, observe, provision

HERE = Path(__file__).resolve().parent


def read(data):
    return rotate(data["local"], data["policy"], data["old"], data["next"],
                  data["certificate"], slot=data["slot"], now=data["now"], trusted=data["trusted"])


class Vectors(unittest.TestCase):
    def test_fresh_devices(self):
        a, b = make(), make()
        self.assertEqual(len(a), 11)
        self.assertTrue(all(a[k] != b[k] for k in a))
        ids = set()
        for slot in range(1, 5):
            names = ("local.bin", "policy.bin", f"old-{slot}.bin", f"next-{slot}.bin", "certificate.bin")
            def apply(files):
                return rotate(*(files[k] for k in names), slot=slot, now=EPOCH+60, trusted=True)
            ids.add(apply(a))
            for name in names:
                with self.subTest(slot=slot, field=name), self.assertRaises(ValueError):
                    apply({**a, name:b[name]})
        self.assertEqual(len(ids), 1)

    def test_examples(self):
        for target in ("socket.socket", "socket.getaddrinfo", "socket.create_connection"):
            self.enterContext(patch(target, side_effect=AssertionError("network")))
        raw = (HERE/"examples.json").read_bytes()
        expected = dict(schema="BOOTSTRAP-004/1", cases=cases())
        self.assertEqual(raw, (json.dumps(expected, sort_keys=True, separators=(",", ":"))+"\n").encode())
        self.assertEqual(sha256(raw).hexdigest(),
                         "2bf1773713c0a35b6d96f2833994b4de095656370746ac991f36b5b7ffec81eb")
        rows = expected["cases"]
        self.assertEqual([x["id"] for x in rows], list(range(1, 51)))
        for r in rows:
            with self.subTest(case=r["id"], change=r["label"]):
                data = {k: bytes.fromhex(r[k]) for k in ("local", "policy", "old", "next", "certificate")}
                data.update({k: r[k] for k in ("slot", "now", "trusted")})
                if r["code"] == "ACCEPT":
                    self.assertEqual(tuple(x.hex() for x in read(data)), (r["initial"], r["final"]))
                else:
                    self.assertEqual((r["code"], r["initial"], r["final"]), ("REJECT", "", ""))
                    with self.assertRaises(ValueError):
                        read(data)

    def test_bounded_inputs(self):
        sample = transition()
        for k in ("local", "policy", "old", "next", "certificate"):
            for value in (None, b"", sample[k][:-1], sample[k]+b"\x00", bytearray(sample[k])):
                with self.subTest(field=k), self.assertRaises(ValueError):
                    read(dict(sample, **{k: value}))
        for field in (dict(trusted=1), dict(slot=True), dict(slot=0), dict(slot=5),
                      dict(now=True), dict(now=-1), dict(now=2**64), dict(now=float(sample["now"]))):
            with self.subTest(field=field), self.assertRaises(ValueError):
                read(dict(sample, **field))

    def test_quorum_combinations(self):
        with self.assertRaisesRegex(ValueError, "successor checkpoint"):
            read(transition(next_commitment=seed(b"unrelated")))
        identities = set()
        for a in (7, 11, 13, 14, 15):
            for b in (7, 11, 13, 14, 15):
                identities.add(read(transition(masks=(a, b, b, a))))
        self.assertEqual(len(identities), 1)


class Restart(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        r = transition()
        self.path = self.home/"port"
        self.args = (self.path, r["local"], r["policy"], r["slot"])
        self.t = r["now"]
        self.old = r["old"]
        self.proof = r["certificate"]
        self.wire = r["next"]
        self.before = Decision("INITIAL", r["initial"])
        self.after = Decision("ACTIVE", r["final"])
        provision(*self.args, self.old, now=EPOCH, trusted=True)

    def at(self, offset, **kwargs):
        return observe(*self.args, now=self.t+offset, trusted=True, **kwargs)

    def test_partition(self):
        self.assertEqual(self.at(-1), self.before)
        with self.assertRaisesRegex(ValueError, "early"):
            self.at(-1, proof=self.proof, successor=self.wire)
        self.assertEqual(self.at(-1), self.before)
        self.assertEqual(self.at(0), Decision("WAIT_CERTIFICATE"))
        self.assertEqual(self.at(0, successor=self.wire), Decision("WAIT_CERTIFICATE"))
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.at(-1)
        self.assertEqual(self.at(119, proof=self.proof), Decision("WAIT_STATE"))
        self.assertEqual(self.at(120, successor=self.wire), self.after)
        self.assertEqual(self.at(121), self.after)
        with self.assertRaises(ValueError):
            self.at(122, successor=self.old)
        self.assertEqual(self.at(122), self.after)

    def test_incomplete_or_expired(self):
        for frame in (self.old, self.wire[:-1], flip(self.wire, -1), None):
            self.assertEqual(self.at(0, proof=self.proof, successor=frame), Decision("WAIT_STATE"))
        self.assertEqual(self.at(120), Decision("WAIT_STATE"))
        self.assertEqual(self.at(121, successor=self.wire), Decision("EXPIRED"))
        self.assertEqual(self.at(122, proof=self.proof, successor=self.wire), Decision("EXPIRED"))
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.at(120, proof=self.proof, successor=self.wire)

    def test_bad_signature_does_not_lock_or_allow_time_rollback(self):
        with self.assertRaisesRegex(ValueError, "signature"):
            self.at(0, proof=flip(self.proof, -1), successor=self.wire)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.at(-1)
        with self.assertRaisesRegex(ValueError, "clock"):
            observe(*self.args, now=self.t+1000, trusted=False)
        self.assertEqual(self.at(0, proof=self.proof, successor=self.wire), self.after)
        alt = transition(masks=(15, 11, 13, 14))
        self.assertEqual(self.at(20, proof=alt["certificate"], successor=alt["next"]), self.after)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.at(21, proof=flip(self.proof, -1))
        self.assertEqual(self.at(239), self.after)
        # Replays did not postpone the original name expiry at EPOCH+300.
        with self.assertRaises(ValueError):
            self.at(240)

    def test_two_authenticated_targets_stop_the_port(self):
        other = transition(second=dict(serial=2))
        self.assertEqual(self.at(0, proof=self.proof, successor=self.wire), self.after)
        self.assertEqual(self.at(1, proof=other["certificate"]), Decision("CONFLICT"))
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.at(2, proof=self.proof, successor=self.wire)

    def test_same_target_concurrent(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.at(0, proof=self.proof, successor=self.wire), range(8)))
        self.assertEqual(results, [self.after]*8)
        self.assertEqual(self.at(1), self.after)

    def test_store_identity_and_damage(self):
        with self.assertRaises(FileExistsError):
            provision(*self.args, self.old, now=EPOCH, trusted=True)
        with self.assertRaises(sqlite3.Error):
            observe(self.home/"absent", *self.args[1:], now=EPOCH, trusted=True)
        self.assertFalse((self.home/"absent").exists())
        with self.assertRaisesRegex(ValueError, "journal"):
            observe(*self.args[:2], flip(self.args[2], -1), 1, now=EPOCH, trusted=True)
        with self.assertRaisesRegex(ValueError, "journal"):
            observe(*self.args[:3], 2, now=EPOCH, trusted=True)
        self.assertEqual(self.at(0, proof=self.proof, successor=self.wire), self.after)
        db = sqlite3.connect(self.path)
        with db:
            db.execute("UPDATE state SET successor=?", (b"",))
        db.close()
        with self.assertRaisesRegex(ValueError, "journal"):
            self.at(0)

    def test_crash_at_commit(self):
        self.assertEqual(self.at(0, proof=self.proof), Decision("WAIT_STATE"))
        code = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import store
from generate import transition
r = transition()
connect = store._open
def terminate(sql):
    if sql == "COMMIT":
        os._exit(73)
def instrument(path):
    db = connect(path)
    if sys.argv[3] == "before":
        db.set_trace_callback(terminate)
    return db
store._open = instrument
x = store.observe(Path(sys.argv[2]), r["local"], r["policy"], 1,
                  now=r["now"], trusted=True, successor=r["next"])
if x.status == "ACTIVE":
    os._exit(74)
"""
        for stage, status, expected in (("before", 73, Decision("WAIT_STATE")), ("after", 74, self.after)):
            p = subprocess.run([sys.executable, "-I", "-B", "-c", code, HERE, self.path, stage], timeout=10)
            self.assertEqual(p.returncode, status)
            self.assertEqual(self.at(0), expected)
