"""Disposable issuer fixtures. No transport path or measured trial."""
from contextlib import ExitStack, closing
from pathlib import Path
import tempfile
import unittest

from issuer11 import Issuer, _call
from relay9 import devices, provision, verify_initial, messages
from bootstrap import BODY, Pins, Port, digest
from link_record import UPDATE, accept
from network import EPOCH, PEERS


class Issuance(unittest.TestCase):
    def test_complete_chains(self):
        for source in (1, 2):
            with self.subTest(source=source), ExitStack() as stack:
                home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                issuer = Issuer(home, devices()[0], source)
                pins = provision.parse(issuer.local)
                trust = Pins(pins.profile, 0, pins.start, pins.witnesses)
                ports = {n: stack.enter_context(closing(Port(home/f"tip-{n}", trust, provision=True)))
                         for n in PEERS}
                prior = pins.start
                for h, mask in enumerate((15, 14, 13, 11, 7, 14, 13, 11), 1):
                    frames = issuer.issue(h)
                    self.assertEqual(set(frames), set(PEERS))
                    now = EPOCH+3*(h-1)
                    if h == 1:
                        initial, _ = messages(issuer.local, issuer.enrollment, None)
                        verify_initial(issuer.local, initial, issuer.first_votes)
                        self.assertEqual(issuer.first_votes[::65], bytes(PEERS))
                        support = frames[1][-556:]
                    for n, raw in frames.items():
                        self.assertEqual(len(raw), 1003 if h == 1 else 939)
                        self.assertEqual(raw[-556:], support)
                        self.assertEqual(raw[14+UPDATE.size+BODY.size], mask)
                        bundle = accept(ports[n], n, raw, now=now, trusted=True, namespace=pins.namespace)
                        self.assertEqual(bundle["registry"]["withdrawn"], None if h < 6 else [source, 3-source])
                        head = ports[n].current(now=now, trusted=True)
                        self.assertEqual((head.height, head.timestamp, head.predecessor), (h, now, prior))
                        if n == 1:
                            identity = head.identity
                            if h == 1:
                                self.assertEqual(identity, digest(initial))
                        self.assertEqual(head.identity, identity)
                    prior = identity
                with self.assertRaises(ValueError):
                    issuer.issue(9)

    def test_driver_order_and_witness_binding(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            issuer = Issuer(home, devices()[0], 1)
            plan = b"\x01"+issuer.local+issuer.enrollment
            other = b"\x02"+plan[1:]
            for height in (True, 0, 2, 9):
                with self.subTest(height=height), self.assertRaises(ValueError):
                    issuer.issue(height)
            issuer.issue(1)
            with self.assertRaises(ValueError):
                issuer.issue(1)
            # Slot one is excluded at H2. Opposite plans share the same H1.
            for op, raw in (("vote", plan+b"\x02"), ("vote", other+b"\x01"),
                            ("vote", plan+b"\x09"), ("vote", plan+b"\x01\x00"),
                            ("bind", other), ("bind", plan)):
                with self.subTest(op=op, length=len(raw)), self.assertRaises(ValueError):
                    _call(op, home, 1, raw)
            self.assertEqual(_call("vote", home, 1, plan+b"\x01"), issuer.first_votes[:65])
            self.assertEqual(set(issuer.issue(2)), set(PEERS))


if __name__ == "__main__":
    unittest.main()
