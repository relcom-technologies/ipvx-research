"""Cumulative local EVM withdrawals on the 20 December probe schedule.

Only probe times and readiness come from the trace. Deployment-only spans
are injected as synthetic costs for full reads. The four contract states are
test inputs, with no transaction, inclusion or finality timing inferred.
"""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bcp.wire import Reject
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import encryption, mac
from publication_budget import bench
from refresh_replay import align, archive
import test_cycle_l as fixture
from test_cycle_l import A, R, B
from window_delivery import MS


class PipeCycle(fixture.Cycle):
    def __init__(self, lab):
        self.lab = lab
        super().__init__(".", lab.registry)

    def open_node(self, n):
        self.chain = self.registry
        port = self.lab.ports[{A: "A", R: "R", B: "B"}[n]]
        journal = self.journals[n] = BoundJournal(":memory:", port.binding.profile, n)
        self.nodes[n] = AdapterCore(port, journal, self.chain.selection, n, mac(n),
                                    decryption_key=encryption(n))

    def clock(self):
        return dict(now=self.lab.wall(), monotonic=self.lab.monotonic(), clock_trusted=True)


class RefreshCycle(unittest.TestCase):
    def refuse(self, x, peer, frame, case, reason):
        start = len(x.trace)
        with self.assertRaises(Reject) as caught:
            x.receive(R, peer, frame, case)
        self.assertEqual(caught.exception.code, reason)
        self.assertEqual(x.trace[start:], [])

    def prepare(self, x, case):
        # Refresh the short-lived sessions and frames under the previous state.
        x.now = x.lab.wall()
        x.handshake(A, R)
        if case == "N06":
            # R-B is already withdrawn. Isolate the subsequent key change.
            self.refuse(x, A, x.probe(), "before rotation", "POLICY_DENIED")
            return A, x.probe(), "KEY_REVOKED"
        x.handshake(R, B)
        control = x.data(case + " control")
        delivered = x.transfer(A, B, control)
        self.assertEqual((delivered.disposition, delivered.plaintext), ("NEW", b"public test"))
        if case == "N07b":
            self.assertEqual(x.transfer(B, A, x.probe(control)).disposition, "RECEIPT")
            data = x.data(case)
            self.assertEqual(x.transfer(A, B, data).disposition, "NEW")
            return B, x.probe(data), "POLICY_DENIED"
        return A, x.data(case), "POLICY_DENIED"

    def test_cumulative_changes_after_shared_publication(self):
        probes, verified, windows = archive()
        openings = {w["first_ready_ms"]: w for w in windows}
        fixture.CumulativeCases.setUpClass()
        chain = fixture.Registry(fixture.CumulativeCases.data)
        lab = self.enterContext(bench(registry=chain))
        align(lab, verified)
        self.enterContext(patch("integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)))
        x = PipeCycle(lab)
        self.addCleanup(x.close)
        changes = []
        for probe in probes:
            ms = probe["elapsed_ms"]
            opening = openings.get(ms)
            if opening and opening["window"] > 1:
                lab.tick = (ms - 1000) * MS
                case = ("N07b", "N07a", "N06")[opening["window"] - 2]
                peer, frame, reason = self.prepare(x, case)
                self.assertEqual(frame.fields["checkpoint"], lab.head)
                self.assertEqual(frame.kind, 6 if case == "N07b" else 5)
            lab.tick = ms * MS
            chain.syncing = False if probe["ready"] else {"busy": True}
            if opening:
                chain.head = opening["window"]
                lab.head = chain.points[chain.head]
                lab.remaining = opening["observed_elapsed_ms"] * MS
            lab.batches.clear()
            point = lab.sender.poll(clock_trusted=True)
            if ms < windows[0]["first_ready_ms"]:
                self.assertIsNone(point)
                continue
            self.assertEqual(point, lab.head)
            if opening and chain.head > 1:
                self.assertEqual(x.journals[R].saved_checkpoint(), frame.fields["checkpoint"])
                self.assertEqual(x.state(R).latest.checkpoint, point)
                self.assertEqual(x.journals[R].saved_checkpoint(), point)
                self.assertLess(x.clock()["now"], frame.fields["expires"])
                self.refuse(x, peer, frame, case, reason)
                changes.append(case)
            for n in (A, R, B):
                self.assertEqual(x.state(n).latest.checkpoint, point)
            self.assertEqual(len(lab.batches), 14 if opening else 1)
        self.assertEqual(changes, ["N07b", "N07a", "N06"])
        self.assertEqual((len(probes), lab.sender._sequence), (244, 236))
