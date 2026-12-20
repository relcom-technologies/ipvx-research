"""Offline reconciliation of actual BCP waves and synthetic process lifetimes."""
from copy import deepcopy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-021"))
from logs21 import DOMAIN, FIRST, HEADER, POINT, STEP, canonical, logs
from test_logs21 import record
from test_waves21 import TOTAL, fixture
from topology import sign


DOMAIN22 = b"IPvX/STREAM-022/report\0"
STOP = FIRST+5*STEP+1_100_000


class Snapshots(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            cls.cases = {mode: fixture(source, mode) for source, mode in
                         ((1, "control"), (1, "prefix7"), (2, "ackgroup"))}

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.case = Path(directory.name)
        self.prepare("prefix7")

    def sign_log(self, n, domain=DOMAIN22, schema="STREAM-022/node/1"):
        data = dict(schema=schema, node=n, source=self.source, total=TOTAL,
                    checkpoint=POINT.encode().hex(), events=self.events[n])
        data["signature"] = sign(n).sign(domain+canonical(data)).hex()
        (self.case/f"bcp-{n}.json").write_bytes(canonical(data)+b"\n")

    def prepare(self, mode):
        self.events, self.raw, self.source, self.rows, self.run = deepcopy(self.cases[mode])
        if mode != "control":
            # Round 4 is partially or entirely in flight when the snapshot closes.
            seven = self.events[7]
            i = next(i for i, e in enumerate(seven) if e[1] == "killed")
            self.held = seven[i][0]+100
            seven[i:] = [[self.held, "held"]]
            self.run["killed_us"] = self.held+100
        for n, rows in self.events.items():
            if n in self.rows:
                i = next(i for i, e in enumerate(rows) if e[1] == "ready")
                rows.insert(i, [5_300_000, "launch", 100+n])
                if n in (1, 2):
                    status = "sent" if n == self.source else "received"
                    end = next(e[0] for e in rows if e[1] == status)-1
                elif n == 7 and mode != "control":
                    status, end = "held", self.held-1
                else:
                    status, end = "stopped", STOP+1
                    rows.append([STOP+2, "stopped"])
                self.rows[n].update(node=n, status=status, end_us=end)
            self.sign_log(n)
        self.capture()

    def capture(self, omit=None):
        wires = [record(self.raw[e[3]], e[0]) for rows in self.events.values()
                 for e in rows if e[1] == "tx" and e[3] != omit]
        (self.case/"control.pcap").write_bytes(HEADER+b"".join(wires))

    def verify(self, outage=True):
        return logs(self.case, self.source, TOTAL, self.rows, self.run, STOP, outage=outage)

    def test_exact_signed_prefix_and_full_tap(self):
        for mode, missing in (("control", 0), ("prefix7", 4), ("ackgroup", 3)):
            with self.subTest(mode=mode):
                self.prepare(mode)
                events, raw, frames = self.verify()
                self.assertEqual(events, self.events)
                self.assertEqual(raw, self.raw)
                self.assertEqual(len(frames), len(raw))
                rx = {e[3] for log in events.values() for e in log if e[1] == "rx"}
                self.assertEqual(len(raw.keys()-rx), missing)
                if missing:
                    self.assertEqual(events[7][-1], [self.held, "held"])
                    self.assertTrue(any(e[1:3] == ["tx", 7] and e[3] not in rx and e[0] < self.held
                                        for log in events.values() for e in log))

    def test_missing_last_tap_or_different_destination(self):
        event = next(e for e in self.events[4] if e[1:3] == ["tx", 7] and e[0] > self.held)
        self.capture(omit=event[3])
        with self.assertRaisesRegex(ValueError, "tap coverage"):
            self.verify()
        self.capture()
        latest = next(e for e in reversed(self.events[27]) if e[1] == "rx")
        self.events[27].remove(latest)
        self.sign_log(27)
        with self.assertRaisesRegex(ValueError, "unpaired"):
            self.verify()

    def test_no_gap_before_held_or_in_previous_round(self):
        seven = self.events[7]
        inbound = [e for e in seven if e[1:3] == ["rx", 4] and e[0] >= FIRST]
        seven.remove(inbound[-2])
        self.sign_log(7)
        with self.assertRaisesRegex(ValueError, "control pairing"):
            self.verify()
        seven.remove(inbound[-1])
        self.sign_log(7)
        with self.assertRaisesRegex(ValueError, "unpaired"):
            self.verify()

    def test_no_synthetic_terminal_or_extra_argument(self):
        for tail in ([[self.held, "held", 0]], [[self.held, "killed"]],
                     [[self.held, "held"], [STOP, "stop"]],
                     [[self.held, "killed"], [self.held, "held"]]):
            with self.subTest(tail=tail):
                prior = self.events[7]
                self.events[7] = prior[:-1]+tail
                self.sign_log(7)
                with self.assertRaises(ValueError):
                    self.verify()
                self.events[7] = prior

    def test_snapshot_bounds(self):
        for at in (self.rows[7]["end_us"]-1, self.run["killed_us"]+1):
            self.events[7][-1][0] = at
            self.sign_log(7)
            with self.assertRaisesRegex(ValueError, "snapshot time"):
                self.verify()
        for at in (self.rows[7]["end_us"], self.run["killed_us"]):
            self.events[7][-1][0] = at
            self.sign_log(7)
            self.verify()

    def test_separate_domains_and_strict_control(self):
        self.prepare("control")
        with self.assertRaisesRegex(ValueError, "wrong scope"):
            self.verify(outage=False)
        self.sign_log(7, domain=DOMAIN)
        with self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
            self.verify()
        self.events[7].remove(next(e for e in reversed(self.events[7]) if e[1] == "rx"))
        self.sign_log(7)
        with self.assertRaisesRegex(ValueError, "unpaired"):
            self.verify()
        for n in self.events:
            self.sign_log(n, domain=DOMAIN, schema="STREAM-021/node/1")
        with self.assertRaisesRegex(ValueError, "unpaired"):
            self.verify(outage=False)


if __name__ == "__main__":
    unittest.main()
