"""Check the timer against the real Python stream window without live links."""
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from timed_peer import TimedPeer
from transfer import Sender


def fixture():
    # Keep only egress local. Exercise the real polling and timer code.
    p = TimedPeer.__new__(TimedPeer)
    p.sender = Sender(b"\x01"*16, b"x"*8193)
    p.cut, p.end = 4096, 5120
    p.core = SimpleNamespace(state=SimpleNamespace(packet=SimpleNamespace(
        checkpoint=SimpleNamespace(number=1))))
    p.events, p.seen, p.links = {}, set(), {3: True, 4: True}
    p.due, p.waiting, p.idle, p.rounds = 1500, False, [], []
    p.writes = []
    p.packet = lambda raw: ("packet", raw)
    p.announce = lambda peer: ("announce", peer)
    p.send = p.writes.append
    return p


class Timer(unittest.TestCase):
    def test_published_timer_examples(self):
        examples = json.loads(Path(__file__).with_name("timer-cases.json").read_bytes())
        self.assertEqual(len({case["name"] for case in examples}), 12)
        for case in examples:
            with self.subTest(case=case["name"]):
                p = fixture()
                p.rebinding, p.n, p.target, p.ms = False, 1, 2, 0
                p.clock = lambda: {}
                # Inject the decision of a verified, fresh advertisement.
                p.core.receive = lambda via: SimpleNamespace(action="CACHE_ROUTE",
                    frame=SimpleNamespace(kind=4, fields={"path": (via, 2)}))
                if case["start"] == "idle":
                    p.sender.base, p.sender.window = 1024, 4
                    p.poll()
                else:
                    self.assertEqual(case["start"], "empty")
                for i, step in enumerate(case["steps"]):
                    self.assertGreaterEqual(step["ms"], p.ms)
                    p.ms, event = step["ms"], step["event"]
                    p.writes.clear()
                    pending = bool(p.sender.flight)
                    try:
                        if event == "poll":
                            p.poll()
                        else:
                            peer = {"R": 3, "S": 4}[event]
                            p.handle_control(peer, peer)
                    except ValueError as exc:
                        self.assertIn(str(exc), ("renewal timeout", "missed deadline",
                            "unexpected return", "renewal suffix", "incomplete window"))
                        self.assertEqual(i, len(case["steps"])-1)
                        self.assertFalse(p.writes)
                        result = "STOP"
                    else:
                        if p.writes:
                            if p.writes == [("announce", 3), ("announce", 4)]:
                                result = "ROUTES"
                            else:
                                self.assertTrue(all(kind == "packet" for kind, _ in p.writes))
                                self.assertIn(len(p.writes), (1, 4))
                                result = "RESUME" if len(p.writes) == 4 else "RETRY" if pending else "DATA"
                        elif p.waiting:
                            result = "PENDING"
                        elif event == "poll":
                            result = "WAIT"
                        else:
                            result = "PARTIAL" if p.seen else "RESET"
                    self.assertEqual((result, p.due), (step["result"], step["due"]), step)

    def test_idle_deadlines_and_no_extra_credit(self):
        p = fixture()
        p.sender.base = 1024
        p.sender.window = 4
        p.ms = 0
        p.poll()
        for when in (1500, 3000, 4500):
            p.ms = when-1
            p.poll()
            self.assertFalse(p.writes)
            p.ms += 1
            p.poll()
            self.assertEqual(p.writes, [("announce", 3), ("announce", 4)])
            p.writes.clear()
            p.renewed()
        p.ms = 5399
        p.poll()
        self.assertFalse(p.writes)
        p.ms = 5400
        p.poll()
        self.assertEqual(len(p.writes), 4)
        self.assertEqual(p.idle, [[1, 8, 0, 5400]])
        self.assertEqual(p.rounds, [[1, 8, ms, ms] for ms in (1500, 3000, 4500)])

    def test_missing_or_unexpected_response(self):
        p = fixture()
        with self.assertRaises(ValueError):
            p.renewed()
        p.ms = 1500
        p.poll()
        p.ms = 1850
        p.poll()
        p.ms = 1851
        with self.assertRaises(ValueError):
            p.poll()
        with self.assertRaises(ValueError):
            p.renewed()
        self.assertEqual(len(p.writes), 2)
        self.assertEqual(p.due, 1500)

    def test_pending_retry_and_no_new_data(self):
        p = fixture()
        p.ms = 1401
        p.poll()
        p.ms = 1500
        p.poll()
        self.assertFalse(p.waiting)
        self.assertEqual(len(p.writes), 1)
        p.ms = 2401
        p.poll()
        self.assertEqual(p.writes, [p.writes[0]]*2)
        self.assertEqual(p.sender.flight, {0: (2, 4401)})
