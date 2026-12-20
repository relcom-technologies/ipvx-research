"""Readiness, failure and age are distinct. All packet inputs are local."""
from contextlib import closing
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bcp.wire import Reject
from publication_budget import bench, SECOND
import refresh_replay as replay
from window_delivery import NODES, Traffic


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = replay.report()

    def test_pinned_input_streams_before_fixture(self):
        for path in ("TRACE", "STAGES"):
            with self.subTest(path=path), patch.object(replay, path) as changed, patch.object(
                    replay, "bench") as opened:
                changed.read_bytes.return_value = b"{}\n"
                with self.assertRaisesRegex(ValueError, "unexpected diagnostic bytes"):
                    replay.replay()
                opened.assert_not_called()

    def test_measured_intervals_and_synthetic_positive_controls(self):
        saved = json.loads((replay.HERE / "refresh_replay.json").read_bytes(),
                           object_pairs_hook=replay.unique)
        self.assertEqual(self.record, saved)
        run = self.record["replay"]
        self.assertEqual((run["probes"], run["waiting_for_initial_state"],
                          run["publications_per_node"], run["reused"]), (244, 8, 236, 232))
        self.assertEqual(run["peak_age_at_publication_s"], 1203)
        gaps = run["observed_intervals"]
        self.assertEqual([g["between_verifications_ms"] for g in gaps], [374639, 385249, 394854])
        self.assertEqual([g["beyond_300_ms"] for g in gaps], [74639, 85249, 94854])
        self.assertEqual([g["between_ready_samples_ms"] for g in gaps], [360011, 360010, 370015])
        self.assertEqual(len(run["openings"]), 4)
        for w in run["openings"]:
            self.assertEqual((w["adapter_requests"], w["adapter_batches"]), (32, 13))
        busy = run["busy_transfers"]
        self.assertEqual([b["at_ms"] for b in busy], [345001, 720012, 1105023])
        self.assertEqual([b["since_probe_ms"] for b in busy], [4991, 4991, 4988])
        for row in run["openings"] + busy:
            self.assertEqual(row["transfer"], dict(frames=12, data="NEW", receipt="RECEIPT",
                                                   plaintext_checked=True))

    def test_reopening_before_300_and_continuous_ready(self):
        # The four real openings are more than 300 s apart. This artificial
        # shorter gap distinguishes a transition from a simple periodic read.
        with bench() as lab:
            reads = []
            for t in range(0, 316, 5):
                lab.tick = t*SECOND
                lab.chain.syncing = {"busy": True} if t == 5 else False
                lab.batches.clear()
                self.assertEqual(lab.sender.poll(clock_trusted=True), lab.head)
                if len(lab.batches) > 1:
                    reads.append(t)
                for port in lab.ports.values():
                    self.assertEqual(lab.read(port), "ACCEPT")
            self.assertEqual(reads, [0, 10, 310])


class FailureTests(unittest.TestCase):
    def setUp(self):
        lab = self.lab = self.enterContext(bench(age=800))
        lab.registry.binding = lab.adapter.binding
        self.enterContext(patch("integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)))
        self.x = self.enterContext(closing(Traffic(lab)))

    def busy_until(self, end):
        lab = self.lab
        for t in range(0, end+1, 5):
            lab.tick = t*SECOND
            lab.chain.syncing = {"busy": True} if t else False
            lab.batches.clear()
            self.assertEqual(lab.sender.poll(clock_trusted=True), lab.head)
            for n in NODES.values():
                self.assertEqual(self.x.state(n).latest.checkpoint, lab.head)
            if t:
                self.assertEqual(lab.batches, [["eth_syncing"]])
            self.assertEqual(lab.source._reader._last_read_ns, 0)
        self.x.transfer("control")
        return self.x.data()

    def denied(self, frame, code):
        lab, x = self.lab, self.x
        self.assertLess(lab.wall(), frame.fields["expires"])

        def journals():
            return [(j.saved_checkpoint(), j.db.total_changes) for j in x.journals.values()]

        before = (journals(), len(x.trace), len(lab.batches))
        for n in NODES.values():
            with self.assertRaisesRegex(Reject, code):
                x.state(n)
        with self.assertRaisesRegex(Reject, code):
            x.receive(NODES["R"], NODES["A"], frame, "denied")
        with self.assertRaisesRegex(Reject, code):
            x.data()
        self.assertEqual((journals(), len(x.trace), len(lab.batches)), before)

    def test_republication_cannot_renew_the_header(self):
        # All three pipes have nearly five seconds left when the header expires.
        lab = self.lab
        self.busy_until(1000)
        lab.tick = 1001*SECOND-1
        self.assertEqual(lab.wall()-lab.head.timestamp, 1800)
        frame = self.x.data()
        lab.tick += 1
        self.assertEqual(lab.wall()-lab.head.timestamp, 1801)
        self.denied(frame, "STATE_STALE")

    def test_forced_read_while_busy_closes_even_a_fresh_view(self):
        lab = self.lab
        frame = self.busy_until(300)
        lab.tick += 1
        lab.batches.clear()
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            lab.sender.poll(clock_trusted=True, barrier=True)
        self.assertEqual(lab.batches, [["eth_syncing"]])
        self.denied(frame, "STATE_UNAVAILABLE")
        self.assertIsNone(lab.sender._key)

    def test_no_new_poll_after_busy_period(self):
        lab = self.lab
        self.busy_until(300)
        lab.tick += 6*SECOND
        self.x.now = lab.wall()
        frame = self.x.data()
        lab.tick += 1
        self.denied(frame, "STATE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
