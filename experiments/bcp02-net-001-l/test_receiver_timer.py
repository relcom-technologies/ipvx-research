"""An idle forwarding core must stay current without user traffic."""
from contextlib import closing, contextmanager
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bcp.wire import Reject
from publication_budget import bench, SECOND
from receiver_timer import ReceiverTimer
from window_delivery import MS, NODES, Traffic, archive, configure


@contextmanager
def hosts():
    with bench() as lab:
        lab.registry.binding = lab.adapter.binding
        with closing(Traffic(lab)) as traffic, patch(
                "integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)):
            timers = {name: ReceiverTimer(traffic.nodes[n], monotonic=lab.monotonic, wall=lab.wall)
                      for name, n in NODES.items()}
            yield lab, traffic, timers


class IdleReceivers(unittest.TestCase):
    def refusal(self, code, fn, *args, **kwargs):
        with self.assertRaises(Reject) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.code, code)

    def test_idle_for_entire_archive_then_first_packet_and_failure(self):
        probes, verified, windows = archive()
        openings = {w["first_ready_ms"]: w for w in windows}
        # The three event loops have distinct phases and no packet input.
        due = {"A": 0, "R": 250*MS, "B": 750*MS}
        counts = dict.fromkeys(due, 0)
        refused = set()
        with hosts() as (lab, traffic, timers):
            configure(lab, verified)

            def dispatch(until, *, failed=False):
                start = len(lab.batches)
                while min(due.values()) < until:
                    name = min(due, key=due.get)
                    self.assertLessEqual(lab.tick, due[name])
                    lab.tick = due[name]
                    timer = timers[name]
                    self.assertEqual(timer.timeout_ms(), 0)
                    if failed:
                        self.refusal("STATE_UNAVAILABLE", timer.service, clock_trusted=True)
                        refused.add(name)
                    else:
                        cp = timer.service(clock_trusted=True)
                        if cp is not None:
                            self.assertEqual(cp, lab.head)
                            counts[name] += 1
                            self.assertEqual(lab.ports[name]._sequence, counts[name])
                    wait = timer.timeout_ms()
                    self.assertEqual(wait, 1000)
                    due[name] += wait*MS
                lab.tick = until
                self.assertEqual(len(lab.batches), start)

            for probe in probes[:-1]:
                t = probe["elapsed_ms"]
                dispatch(t*MS)
                lab.chain.syncing = False if probe["ready"] else {"busy": True}
                change = openings.get(t)
                if change:
                    lab.chain.head = change["window"]
                    lab.head = lab.chain.points[lab.chain.head]
                exchange = lab.exchange

                def delayed(*args):
                    if change and not lab.batches:
                        # Keep the independent timers running even when the
                        # reader is between invalidation and publication.
                        dispatch((t+change["observed_elapsed_ms"])*MS)
                    return exchange(*args)

                lab.batches.clear()
                with patch.object(lab, "exchange", delayed):
                    lab.sender.poll(clock_trusted=True)
                self.assertEqual(len(lab.batches), 14 if change else 1)

            first_packet = probes[-1]["elapsed_ms"] - 1
            dispatch(first_packet*MS)
            self.assertFalse(traffic.trace)
            self.assertEqual(counts, {"A": 231, "R": 231, "B": 231})
            self.assertTrue(all(j.saved_checkpoint() == lab.head for j in traffic.journals.values()))
            self.assertEqual(traffic.transfer(1), dict(frames=12, plaintext_checked=True,
                                                     data="NEW", receipt="RECEIPT"))
            self.assertEqual(lab.batches, [["eth_syncing"]])

            dispatch(probes[-1]["elapsed_ms"]*MS)
            lab.chain.syncing = False
            with patch.object(lab.adapter, "read", side_effect=Reject("STATE_UNAVAILABLE")) as read:
                self.refusal("STATE_UNAVAILABLE", lab.sender.poll, clock_trusted=True)
                dispatch(lab.tick+SECOND, failed=True)
                self.assertEqual(refused, set(NODES))
                for n in NODES.values():
                    self.refusal("STATE_UNAVAILABLE", traffic.state, n)
                read.assert_called_once()

    def test_timer_during_marker_gap_does_not_authorize_or_spin(self):
        with hosts() as (lab, traffic, timers):
            lab.sender.poll(clock_trusted=True)
            timer = timers["R"]
            self.assertEqual(timer.service(clock_trusted=True), lab.head)
            lab.tick = 5*SECOND
            commit = os.pwrite

            def held(*args):
                self.refusal("STATE_UNAVAILABLE", timer.service, clock_trusted=True)
                self.refusal("STATE_UNAVAILABLE", traffic.state, NODES["R"])
                self.assertEqual(timer.timeout_ms(), 1000)
                self.assertEqual(lab.ports["R"]._sequence, 1)
                return commit(*args)

            with patch.object(os, "pwrite", held):
                lab.sender.poll(clock_trusted=True)
            lab.tick += SECOND-1
            self.assertIsNone(timer.service(clock_trusted=True))
            self.assertEqual(timer.timeout_ms(), 1)
            lab.tick += 1
            self.assertEqual(timer.service(clock_trusted=True), lab.head)
            self.assertEqual(lab.ports["R"]._sequence, 2)

    def test_suspension_still_rejects_an_expired_prefix(self):
        with hosts() as (lab, traffic, timers):
            timer = timers["R"]
            for t in (0, 5, 10, 15):
                lab.tick = t*SECOND
                lab.sender.poll(clock_trusted=True)
                if t == 0:
                    self.assertEqual(timer.service(clock_trusted=True), lab.head)
            self.refusal("TIME_UNTRUSTED", timer.service, clock_trusted=True)
            self.refusal("TIME_UNTRUSTED", timer.timeout_ms)
            self.assertEqual(lab.ports["R"]._sequence, 1)
            self.refusal("TIME_UNTRUSTED", traffic.state, NODES["R"])

    def test_clock_loss_or_backwards_tick_never_reschedules(self):
        with hosts() as (lab, _, timers):
            lab.tick = SECOND
            self.assertIsNone(timers["A"].service(clock_trusted=True))
            self.refusal("TIME_UNTRUSTED", timers["R"].service, clock_trusted=False)
            lab.tick -= 1
            self.refusal("TIME_UNTRUSTED", timers["A"].timeout_ms)
            lab.tick += SECOND
            for name in ("R", "A"):
                self.refusal("TIME_UNTRUSTED", timers[name].service, clock_trusted=True)

    def test_closed_writer_leaves_no_usable_snapshot(self):
        with hosts() as (lab, traffic, timers):
            lab.sender.poll(clock_trusted=True)
            self.assertEqual(timers["R"].service(clock_trusted=True), lab.head)
            # Replace this writer with a harmless open descriptor. The bench
            # owns the descriptor number and still closes it on scope exit.
            index = list(lab.ports).index("R")
            with open(os.devnull, "wb") as sink:
                os.dup2(sink.fileno(), lab.sender.outputs[index])
            lab.tick += SECOND
            self.refusal("STATE_UNAVAILABLE", timers["R"].service, clock_trusted=True)
            self.refusal("STATE_UNAVAILABLE", traffic.state, NODES["R"])

    def test_quiet_pipe_does_not_recommit_stored_state(self):
        with hosts() as (lab, traffic, timers):
            core = traffic.nodes[NODES["R"]]
            timer = timers["R"]
            with patch.object(core, "state", wraps=core.state) as read:
                self.assertIsNone(timer.service(clock_trusted=True))
                read.assert_not_called()
                lab.sender.poll(clock_trusted=True)
                lab.tick = SECOND
                self.assertEqual(timer.service(clock_trusted=True), lab.head)
                for t in (2, 3, 4, 5, 6, 7):
                    lab.tick = t*SECOND
                    self.assertIsNone(timer.service(clock_trusted=True))
                read.assert_called_once()
            self.refusal("STATE_UNAVAILABLE", traffic.state, NODES["R"])

    def test_nonfinite_wall_reading_latches_failure(self):
        with hosts() as (lab, _, timers):
            lab.sender.poll(clock_trusted=True)
            timer = timers["R"]
            with patch.object(timer, "wall", return_value=float("nan")):
                self.refusal("TIME_UNTRUSTED", timer.service, clock_trusted=True)
            lab.tick = SECOND
            self.refusal("TIME_UNTRUSTED", timer.service, clock_trusted=True)
