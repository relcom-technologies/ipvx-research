"""Separate packet and session deadlines from the port decision."""
from contextlib import contextmanager
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from exercise_relay import B, Check, HERE, PORT, RelayFixture, T, Trial, load


class PendingData(unittest.TestCase):
    @contextmanager
    def prepared(self):
        rows = load(PORT/"cases.json")["cases"][30:40]
        program = [sys.executable, "-I", "-B", HERE.parent/"bootstrap-006"/"recovery_worker.py"]
        with tempfile.TemporaryDirectory() as work:
            trial = Trial(Path(work)/"case", program, rows)
            with RelayFixture(trial.home/"relay", trial.row) as f, trial.open() as send:
                run = Check(trial, f)
                trial.prepare(run.source, send, "conflict")
                raw, key = run.prepare(send)
                yield run, send, raw, key

    def test_inclusive_limit(self):
        with self.prepared() as (run, send, raw, key):
            run.f.set_time(T+61)
            self.assertEqual(run.gate.transmit(send, key), "SENT")
            self.assertEqual(len(run.f.sent), 1)
            self.assertTrue(run.f.check(raw, run.f.sent[0]))
            run.empty()

    def test_expired_data_with_active_port(self):
        with self.prepared() as (run, send, _, key):
            run.f.set_time(T+62)
            self.assertEqual(run.source.probe(send, T+62), run.trial.active)
            self.assertEqual(run.gate.transmit(send, key), "EXPIRED")
            self.assertEqual(run.f.sent, [])
            run.empty()

    def test_outgoing_session(self):
        for fault in ("removed", "replaced", "monotonic"):
            with self.subTest(fault=fault), self.prepared() as (run, send, _, key):
                relay = run.f.relay
                clock = relay.clock()
                if fault == "removed":
                    del relay.core._sessions[relay.links[B]]
                elif fault == "replaced":
                    relay.links[B] = bytes(32)
                else:
                    clock["monotonic"] += 201
                with patch.object(relay, "clock", return_value=clock):
                    self.assertEqual(run.gate.transmit(send, key), "SESSION_EXPIRED")
                self.assertEqual(run.f.sent, [])
                run.empty()

    def test_prefix_change_flushes_other_output(self):
        with self.prepared() as (run, send, _, key):
            _, other = run.prepare(send)
            run.f.set_time(T+2)
            run.source.enqueue(T+2, proof=run.trial.cert)
            self.assertEqual(run.source.deliver(send, T+2)["decision"], "ACTIVE")
            self.assertEqual(run.gate.transmit(send, key), "STALE")
            run.empty()
            self.assertEqual(run.gate.transmit(send, other), "NO_TICKET")
            self.assertEqual(run.f.sent, [])
