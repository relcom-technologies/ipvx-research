"""Disposable local worker tests. No transport path or measurement driver."""
from contextlib import ExitStack, closing
from pathlib import Path
import tempfile
import unittest

from issuer12 import Issuer, _call
from relay9 import devices, messages, provision, verify_initial
from bootstrap import BODY, Pins, Port, digest
from link_record import UPDATE, accept
from network import EPOCH, PEERS


class Issuance(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.issuer = Issuer(self.home, devices()[0])
        self.bound = self.issuer.local+self.issuer.enrollment

    def test_variable_intervals_and_late_choice(self):
        issuer = self.issuer
        p = provision.parse(issuer.local)
        trust = Pins(p.profile, 0, p.start, p.witnesses)
        ports = {n: self.stack.enter_context(closing(Port(self.home/f"tip-{n}", trust,
                                                        provision=True))) for n in PEERS}
        prior = p.start
        for h, elapsed in enumerate((0, 3, 5, 6, 11, 15, 18, 21), 1):
            updates = issuer.issue(elapsed, 0 if h < 5 else 2)
            self.assertEqual(set(updates), set(PEERS))
            if h == 1:
                first, _ = messages(issuer.local, issuer.enrollment, None)
                verify_initial(issuer.local, first, issuer.first_votes)
                self.assertEqual(issuer.first_votes[::65], bytes(PEERS))
            for n, raw in updates.items():
                self.assertEqual(len(raw), 1003 if h == 1 else 939)
                self.assertEqual(raw[14+UPDATE.size+BODY.size], (15, 14, 13, 11, 7, 14, 13, 11)[h-1])
                now = EPOCH+elapsed
                result = accept(ports[n], n, raw, now=now, trusted=True, namespace=p.namespace)
                self.assertEqual(result["registry"]["withdrawn"], None if h < 5 else [2, 1])
                head = ports[n].current(now=now, trusted=True)
                self.assertEqual((head.height, head.timestamp, head.predecessor), (h, now, prior))
                if n == 1:
                    identity = head.identity
                    if h == 1:
                        self.assertEqual(identity, digest(first))
                self.assertEqual(head.identity, identity)
            prior = identity
        with self.assertRaisesRegex(ValueError, "too many heights"):
            issuer.issue(21, 2)

    def test_skipped_worker_verifies_prefix_and_remembers_its_vote(self):
        issuer = self.issuer
        issuer.issue(0, 0)
        prefix = self.bound+issuer._history
        # Slot one is absent from the H2 quorum.
        with self.assertRaises(ValueError):
            _call("vote", self.home, 1, prefix+bytes([3, 0]))
        issuer.issue(3, 0)
        prefix = self.bound+issuer._history
        command = bytes([7, 1])
        # Even a signature on a skipped height must verify before this slot votes.
        damaged = prefix[:-1]+bytes([prefix[-1] ^ 1])
        with self.assertRaises(ValueError):
            _call("vote", self.home, 1, damaged+command)
        log = self.home/"votes-1"
        self.assertEqual(log.stat().st_size, 32)
        # First worker exits after deciding. The driver has no H3 certificate.
        vote = _call("vote", self.home, 1, prefix+command)
        saved = log.read_bytes()
        self.assertEqual(len(saved), 64)
        for elapsed, selector in ((7, 0), (7, 2), (6, 1)):
            with self.assertRaises(ValueError):
                _call("vote", self.home, 1, prefix+bytes([elapsed, selector]))
        self.assertEqual(vote, _call("vote", self.home, 1, prefix+command))
        update = issuer.issue(7, 1)[1]
        offset = 14+UPDATE.size+BODY.size+1
        self.assertEqual(update[offset:offset+64], vote[1:])
        self.assertEqual(saved, log.read_bytes())
        for selector in (0, 2):
            with self.assertRaises(ValueError):
                issuer.issue(8, selector)
        issuer.issue(8, 1)

    def test_reject_invalid_commands_and_partial_log(self):
        issuer = self.issuer
        for cmd in ((True, 0), (0, False), (1, 0), (0, 1), (-1, 0), (22, 0)):
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                issuer.issue(*cmd)
        issuer.issue(0, 0)
        for cmd in ((0, 0), (4, 0), (3, 2)):
            with self.assertRaises(ValueError):
                issuer.issue(*cmd)
        issuer.issue(3, 0)
        for cmd in ((2, 0), (3, 0), (9, 0), (5, 3)):
            with self.assertRaises(ValueError):
                issuer.issue(*cmd)
        with self.assertRaises(ValueError):
            _call("bind", self.home, 1, self.bound)
        with (self.home/"votes-1").open("ab") as f:
            f.write(b"x")
        with self.assertRaises(ValueError):
            issuer.issue(4, 1)
        self.assertEqual((self.home/"votes-1").stat().st_size, 33)


if __name__ == "__main__":
    unittest.main()
