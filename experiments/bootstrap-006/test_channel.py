"""Focused regressions for the source and its private pipe."""
import json
from pathlib import Path
import selectors
import sys
import tempfile
import unittest
from unittest.mock import patch

from recover import DENY, HERE, PORT, T, Trial, WAIT


class Channel(unittest.TestCase):
    def setUp(self):
        rows = json.loads((PORT/"cases.json").read_bytes())["cases"]
        root = self.enterContext(tempfile.TemporaryDirectory())
        program = [sys.executable, "-I", "-B", HERE/"recovery_worker.py"]
        self.trial = Trial(Path(root)/"case", program, rows[:10])

    def test_timeout_must_discard_the_pipe(self):
        trial = self.trial
        source = trial.reopen()
        with trial.open() as send:
            trial.prepare(source, send, "conflict")
            # Withhold the first readiness notification after dispatch.
            # The worker may still send ACTIVE into the unread pipe.
            with patch.object(selectors.DefaultSelector, "select", return_value=[]):
                self.assertEqual(source.probe(send, T+2), WAIT)
            self.assertEqual(source.probe(send, T+1801), WAIT)
        with trial.open() as send:
            self.assertEqual(trial.reopen().probe(send, T+1801), DENY)

    def test_wait_records_the_current_time_before_redelivery(self):
        trial = self.trial
        source = trial.reopen()
        with trial.open() as send:
            trial.prepare(source, send, "install")
            source.enqueue(T+120, successor=trial.state)
            self.assertEqual(source.probe(send, T+121), WAIT)
            source = trial.reopen()
            with self.assertRaisesRegex(ValueError, "source clock rollback"):
                source.deliver(send, T+120)
            self.assertEqual(source.deliver(send, T+121)["decision"], "EXPIRED")

    def test_source_restore_before_unsent_conflict_is_outside_the_guarantee(self):
        trial = self.trial
        source = trial.reopen()
        with trial.open() as send:
            trial.prepare(source, send, "conflict")
            before = source.path.read_bytes()
            source.enqueue(*trial.jobs["conflict"])
            self.assertEqual(source.probe(send, T+2), WAIT)
            # Negative control on disposable data only. The receiver has
            # never seen the queued record. Time still moves forwards.
            source.path.write_bytes(before)
            self.assertEqual(trial.reopen().probe(send, T+3), trial.active)
