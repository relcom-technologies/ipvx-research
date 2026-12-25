"""What BCP 0.2 settles before a session and what it leaves to the first DATA.

Real frames pass through AdapterCore. The registry answers come from the EVM
fixture, then single directed rules are edited, so this is not a chain reading.
Bootstrap revision 03, section 6.4, asks for class, size and a cost ceiling
before HELLO. These cases record where the present profile differs.
"""
from dataclasses import replace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from adapters.bcp02.rpc import PinnedHTTPS
from bcp.wire import Reject
from integration.bcp02.tests.cycle_fixture import Harness

A, B, R = 1, 2, 3
WITHDRAWN = dict(version=2, status=2)
# 128 application octets, a 72-octet stream header and the 16-octet tag.
RECORD = 128 + 72 + 16


class NeighborScope(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("time.monotonic", return_value=1000.0))
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError("network forbidden")))
        self.enterContext(patch.object(PinnedHTTPS, "_exchange",
                                       lambda transport, *args: self.lab.chain.exchange(transport, *args)))

    def start(self, **changes):
        """A new A-R-B lab in which every node reads the same edited rules."""
        self.lab = Harness(self.enterContext(TemporaryDirectory()))
        self.addCleanup(self.lab.close)
        rules = {self.lab.chain.edges[name]: change for name, change in changes.items()}

        def edited(snapshot):
            return replace(snapshot, edges={rule: replace(edge, **rules.get(rule, {}))
                                            for rule, edge in snapshot.edges.items()})

        for node in self.lab.nodes.values():
            def read(*args, original=node.adapter.read, **kwargs):
                bundle = original(*args, **kwargs)
                return replace(bundle, view=replace(bundle.view, packet=edited(bundle.view.packet),
                                                    latest=edited(bundle.view.latest)))
            self.enterContext(patch.object(node.adapter, "read", read))
        return self.lab

    def denied(self, call, *args, **kwargs):
        with self.assertRaises(Reject) as rejected:
            call(*args, **kwargs)
        self.assertEqual(rejected.exception.code, "POLICY_DENIED")

    def test_one_withdrawn_direction_stops_both_initiators_after_hello(self):
        """Expected by the draft: no HELLO. Observed: HELLO is sent and stays unanswered."""
        for direction in ("ar", "ra"):
            for initiator, responder in ((A, R), (R, A)):
                with self.subTest(withdrawn=direction, initiator=initiator):
                    lab = self.start(**{direction: WITHDRAWN})
                    self.denied(lab.handshake, initiator, responder)
                    self.assertEqual([(row["stage"], row["receiver"], row["action"]) for row in lab.trace],
                                     [("HELLO", responder, "PENDING_CHALLENGE")])
                    # The responder's own check refused it. The CHALLENGE never left.
                    self.assertFalse(lab.nodes[responder]._core._confirms)
                    self.assertFalse(any(node._core._sessions for node in lab.nodes.values()))

    def test_each_direction_keeps_its_own_version(self):
        lab = self.start(ar=dict(version=7), ra=dict(version=3))
        lab.handshake(A, R)
        view = lab.state(A)
        ar, ra = (lab.chain.edges[name] for name in ("ar", "ra"))
        self.assertEqual([view.edge(ar, 7, A, R).version, view.edge(ra, 3, R, A).version], [7, 3])
        for rule, version, ends in ((ar, 3, (A, R)), (ra, 7, (R, A))):
            self.denied(view.edge, rule, version, *ends)

    def test_an_admitted_neighbor_is_not_a_permitted_transfer(self):
        """Expected by the draft: class and size are refused before HELLO. Observed: at the first DATA."""
        cases = {
            "class": (dict(ar=dict(traffic_mask=2), ra=dict(traffic_mask=2)), 15),
            "size": (dict(ar=dict(max_ciphertext=RECORD-1), ra=dict(max_ciphertext=RECORD-1)), RECORD-16),
            "next hop": (dict(rb=WITHDRAWN), 15),
        }
        for name, (changes, octets) in cases.items():
            with self.subTest(name):
                lab = self.start(**changes)
                lab.handshake(A, R)
                self.assertEqual([row["stage"] for row in lab.trace], ["HELLO", "CHALLENGE", "CONFIRM"])
                self.denied(lab.data, plaintext=bytes(octets))
                self.assertEqual(lab.journals[A].db.execute("SELECT * FROM requests").fetchall(), [])

    def test_a_full_stream_record_fits_exactly_and_no_cost_ceiling_applies(self):
        lab = self.start(ar=dict(max_ciphertext=RECORD, cost=2**32-1), ra=dict(cost=2**32-1))
        lab.handshake(A, R)
        frame = lab.data(plaintext=bytes(RECORD-16))
        self.assertEqual(len(frame.fields["ciphertext"]), RECORD)


if __name__ == "__main__":
    unittest.main()
