"""Exercise the private relay process using existing captures. No network devices."""
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

from fixture import CASES, GRANT, PACKET, PCAP, TOTAL, fixtures
from outage_relay import Outage, StoppedRelay, _Port
from transit import build_library


EVIDENCE = Path(__file__).resolve().parent/"evidence"


def history(source, fault):
    results = json.loads((EVIDENCE/"results.json").read_bytes())
    row = results[CASES.index((source, fault))]
    path = fixtures(source, bytes.fromhex(row["label"]))[0][0]
    nodes, forward, reverse = path["nodes"], path["forward"], path["reverse"]
    i = nodes.index(7)
    keys = forward[i-1] + forward[i] + reverse[i] + reverse[i-1]
    data = (EVIDENCE/f"{source}-{fault}.pcap").read_bytes()
    packets = []
    cursor = len(PCAP)
    while cursor < len(data):
        sec, us, size, _ = PACKET.unpack_from(data, cursor)
        cursor += PACKET.size
        packets.append((sec*1_000_000+us, data[cursor:cursor+size]))
        cursor += size
    visits = [(raw[18]-1, when, raw, packets[n+1][1]) for n, (when, raw) in enumerate(packets)
              if raw[5] == 7 and raw[22:54] == path["context"]]
    return (0, i, TOTAL, nodes, path["context"], keys), visits


class RelayProcess(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.library = build_library(Path(work.name))

    def test_only_confirmed_stop_on_each_planned_ingress(self):
        for source, fault in CASES:
            outage = Outage(fault)
            args, visits = history(source, fault)
            with self.subTest(source=source, fault=fault), ExitStack() as stack:
                relay = stack.enter_context(outage(self.library, *args))
                relay.grant(0, GRANT)
                for side, now, raw, expected in visits[:-1]:
                    self.assertEqual(relay.frame(side, now, raw), expected)
                    self.assertTrue(relay.current(now))
                self.assertIsNone(outage.report)
                side, now, raw, _ = visits[-1]
                with self.assertRaises(StoppedRelay):
                    relay.frame(side, now, raw)
                self.assertEqual(relay.child.returncode, -signal.SIGKILL)
                self.assertEqual(outage.report, dict(node=7, signal=9, side=int(fault == "final"),
                                 offset=29440 if fault == "prefix7" else 40961,
                                 ingress_hop=raw[19], input_sha256=sha256(raw).hexdigest()))
                self.assertEqual(relay.child.stdout.read(), b"")
                stack.close()  # Transit closes the lane this way even on an exception.
                self.assertTrue(relay.child.stdout.closed and relay.child.stdin.closed)
                with self.assertRaises(ValueError):
                    stack.enter_context(outage(self.library, *args))

    def test_valid_close_and_renewal_are_not_stops(self):
        args, visits = history("python", "prefix7")
        outage = Outage("prefix7")
        with outage(self.library, *args) as relay:
            relay.grant(0, GRANT)
            relay.grant(2_000_000, 6_000_000)
            side, _, raw, expected = visits[0]
            self.assertEqual(relay.frame(side, 5_000_000, raw), expected)
            self.assertFalse(relay.current(6_000_000))
        self.assertEqual(relay.child.returncode, 0)
        self.assertIsNone(outage.report)

    def test_ordinary_rejection_at_target(self):
        args, visits = history("go", "final")
        outage = Outage("final")
        with self.assertRaises(ValueError), outage(self.library, *args) as relay:
            relay.grant(0, GRANT)
            for side, now, raw, expected in visits[:-1]:
                self.assertEqual(relay.frame(side, now, raw), expected)
            side, now, raw, _ = visits[-1]
            relay.frame(side, now, raw[:-1]+bytes([raw[-1] ^ 1]))
        self.assertIsNone(outage.report)

    def test_wrong_signal_extra_bytes_or_prior_exit(self):
        args, visits = history("python", "prefix7")
        _, index, _, nodes, _, keys = args
        side, now, raw, output = visits[-1]
        ready = b"READY_TO_FORWARD" + sha256(raw).digest() + sha256(output).digest()
        for poll, status, extra in ((None, -15, b""), (None, -9, b"x"), (-9, -9, b"")):
            child = Mock(stdout=BytesIO(extra))
            child.poll.return_value = poll
            child.wait.return_value = status
            outage = Outage("prefix7")
            relay = _Port(outage, child, index, nodes, keys)
            relay.forwarded = [23, 2]
            with patch.object(relay, "request", return_value=ready), self.assertRaises(ValueError):
                relay.frame(side, now, raw)
            self.assertIsNone(outage.report)
            if poll is not None:
                child.kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
