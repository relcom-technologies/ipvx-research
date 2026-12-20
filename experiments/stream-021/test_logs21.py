"""Synthetic local lifetimes plus real in-memory opening frames and signatures."""
from copy import deepcopy
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from logs21 import DOMAIN, FIRST, HEADER, NOW, POINT, STEP, TTL, canonical, logs
from test_replay21 import TOTAL, fixture
from topology import PEERS, path, sign


STOP = FIRST+4*STEP+1_100_000


def record(wire, at):
    return pack("<IIII", NOW+at//1_000_000, at%1_000_000, len(wire), len(wire))+wire


class Logs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            cls.cases = {source: fixture(source)[:2] for source in (1, 2)}

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.case = Path(folder.name)
        self.prepare(1, "control")

    def sign_log(self, n):
        report = dict(schema="STREAM-021/node/1", node=n, source=self.source, total=TOTAL,
                      checkpoint=POINT.encode().hex(), events=self.events[n])
        report["signature"] = sign(n).sign(DOMAIN+canonical(report)).hex()
        file = self.case/f"bcp-{n}.json"
        file.write_bytes(canonical(report)+b"\n")
        return file

    def prepare(self, source, mode):
        self.source = source
        self.run = dict(source=source, mode=mode, total=TOTAL, done_us=STOP+1000)
        if mode != "control":
            self.run.update(killed=7, signal="SIGKILL", killed_us=11_000_000)
        self.events, self.raw = deepcopy(self.cases[source])
        self.rows = {}
        # Grouping by observer port deliberately differs from global receive order.
        self.keys = [e[3] for n in PEERS for e in self.events[n] if e[1] == "tx"]
        self.pcap = self.case/"control.pcap"
        self.capture(self.keys)
        for n in PEERS:
            log = self.events[n]
            lanes = [i for i, base in enumerate((3, 23)) if n in path(base, 0, source)]
            if lanes:
                log.extend([[5_300_000, "launch", 100+n],
                            [7_000_000 if n == source else 5_400_000, "ready"]])
                first = 3 if n == source else 0
                dead = n == 7 and mode != "control"
                for k in range(first, 4):
                    origin = FIRST+k*STEP
                    for lane in lanes:
                        log.append([origin+10, "grant", k, lane, origin+TTL])
                status = {source: "sent", 3-source: "received"}.get(n, "held" if dead else "stopped")
                end = 10_999_999 if dead else 12_000_000 if n <= 2 else STOP+2
                self.rows[n] = dict(node=n, status=status, start_us=FIRST+first*STEP+20, end_us=end)
                if n <= 2 or dead:
                    log.append([end+1, "killed" if dead else status])
            log.append([STOP+1, "stop"])
            if n in self.rows and self.rows[n]["status"] == "stopped":
                log.append([STOP+3, "stopped"])
            self.sign_log(n)

    def capture(self, keys, at=6_000_000):
        self.pcap.write_bytes(HEADER+b"".join(record(self.raw[k], at) for k in keys))

    def verify(self, stop=STOP):
        return logs(self.case, self.source, TOTAL, self.rows, self.run, stop)

    def test_control_and_interrupted(self):
        for source, mode in ((1, "control"), (2, "prefix7"), (1, "ackgroup")):
            with self.subTest(source=source, mode=mode):
                self.prepare(source, mode)
                events, raw, frames = self.verify()
                self.assertEqual(events, self.events)
                self.assertEqual(raw, self.raw)
                self.assertEqual(frames, [[n, e[2], len(raw[e[3]])] for n in PEERS
                                          for e in self.events[n] if e[1] == "tx"])

    def test_signature_and_exact_bytes(self):
        file = self.sign_log(1)
        file.write_bytes(file.read_bytes()+b"\n")
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            self.verify()
        file = self.sign_log(1)
        file.write_bytes(file.read_bytes().replace(b'"launch",101', b'"launch",201'))
        with self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
            self.verify()
        file.write_bytes(b" "*((512 << 10)+1))
        with self.assertRaisesRegex(ValueError, "size"):
            self.verify()

    def test_frame_coverage_and_time(self):
        for keys in (self.keys[:-1], self.keys+[self.keys[-1]]):
            self.capture(keys)
            with self.assertRaises(ValueError):
                self.verify()
        for at in (0, self.run["done_us"]):
            self.capture(self.keys, at)
            with self.assertRaisesRegex(ValueError, "tap time"):
                self.verify()
        self.capture(self.keys)
        self.pcap.write_bytes(self.pcap.read_bytes()+b"\0")
        with self.assertRaisesRegex(ValueError, "PCAP"):
            self.verify()

    def test_same_link_order_and_send_causality(self):
        a, b = [e[3] for e in self.events[1] if e[1:3] == ["tx", 3]][:2]
        i, j = self.keys.index(a), self.keys.index(b)
        self.keys[i], self.keys[j] = self.keys[j], self.keys[i]
        self.capture(self.keys)
        with self.assertRaisesRegex(ValueError, "link order"):
            self.verify()
        first = self.events[3][0]
        self.assertEqual(first[1:3], ["rx", 1])
        first[0] = 0
        self.sign_log(3)
        with self.assertRaisesRegex(ValueError, "control pairing"):
            self.verify()

    def test_resigned_invalid_events(self):
        for n, op, args in ((1, "launch", [102]), (3, "ready", [1]), (2, "grant", [0, False, FIRST+TTL]),
                            (7, "grant", [1, 0, FIRST+TTL]), (2, "received", [0])):
            with self.subTest(n=n, op=op):
                event = next(e for e in self.events[n] if e[1] == op)
                original = event[2:]
                event[2:] = args
                self.sign_log(n)
                with self.assertRaises(ValueError):
                    self.verify()
                event[2:] = original
                self.sign_log(n)
        self.events[5].insert(-1, [5_500_000, "launch", 105])
        self.sign_log(5)
        with self.assertRaisesRegex(ValueError, "unassigned"):
            self.verify()

    def test_lifetimes_and_kill_binding(self):
        with self.assertRaisesRegex(ValueError, "quiet"):
            self.verify(STOP-200_000)
        self.rows[3]["end_us"] = STOP
        with self.assertRaisesRegex(ValueError, "relay shutdown"):
            self.verify()
        self.prepare(2, "ackgroup")
        self.run["killed_us"] -= 1
        with self.assertRaisesRegex(ValueError, "kill time"):
            self.verify()
        self.run["killed_us"] += 1
        self.events[7].insert(-1, [12_500_000, "grant", 4, 0, FIRST+4*STEP+TTL])
        self.sign_log(7)
        with self.assertRaisesRegex(ValueError, "local grant"):
            self.verify()

    def test_surplus_status_and_early_worker_start(self):
        self.rows[1]["start_us"] = FIRST+3*STEP
        with self.assertRaisesRegex(ValueError, "initial grant"):
            self.verify()
        self.rows[1]["start_us"] += 20
        self.events[1].insert(-1, [12_000_002, "sent"])
        self.sign_log(1)
        with self.assertRaisesRegex(ValueError, "lifecycle"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
