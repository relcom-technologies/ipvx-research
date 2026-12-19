"""Protocol controls independent of the ROUTE-008 outer report checks."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from profile8 import HALT, PROFILE
from bcp.wire import Reject, decode_ethernet, digest
import eight_protocol as protocol
from test_eight_nodes import simulate


class ConfirmationReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trials = {mode: simulate(mode) for mode in ("single", "both")}

    def test_omitted_frames_still_require_valid_transcripts(self):
        for mode, target in (("single", 13), ("both", 7)):
            state, original, wires = self.trials[mode]
            events = original[target]["events"]
            positions = [i for i, e in enumerate(events) if e[1] == "loss"]
            self.assertEqual(len(positions), 1 if mode == "single" else 2)
            for i in positions:
                with self.subTest(mode=mode, index=i):
                    # Substitute damaged bytes at the observed input. This
                    # deliberately bypasses the outer tap and signature joins
                    # to exercise the receiver-side control in isolation.
                    rows = deepcopy(original)
                    events = rows[target]["events"]
                    raw = wires[events[i][3]]
                    bad = raw[:-1]+bytes([raw[-1] ^ 1])
                    key = digest(bad).hex()
                    events[i-1][3] = events[i][3] = key
                    with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
                        protocol.verify(state, rows, dict(wires, **{key: bad}))

    def test_final_session_used_for_both_probe_directions(self):
        state, rows, wires = self.trials["both"]
        sessions = []
        for t, op, *args in rows[7]["events"]:
            if t > HALT and op == "tx" and args[0] == 13:
                frame = decode_ethernet(wires[args[1]], PROFILE)[2]
                if frame.kind == 3:
                    sessions.append(frame.fields["session"])
        self.assertEqual(len(sessions), 2)
        self.assertNotEqual(*sessions)
        probe = protocol.probe_replacement
        pairs = {}

        def record(state, n, raw, clock, old, new):
            probe(state, n, raw, clock, old, new)
            if {old.initiator, old.responder} == {7, 13}:
                self.assertNotIn(old.identity, sessions)
                pairs[n] = new.identity

        with patch.object(protocol, "probe_replacement", record):
            self.assertEqual(protocol.verify(state, rows, wires), 4)
        self.assertEqual(pairs, {7: sessions[-1], 13: sessions[-1]})

    def test_provisional_session_does_not_accept_its_old_input(self):
        state, rows, wires = self.trials["single"]
        reject, = [e for e in rows[7]["events"] if e[0] > HALT and e[1] == "reject"]
        self.assertEqual(reject[2::2], [13, "AUTH_FAILED"])
        altered = deepcopy(rows)
        event = next(e for e in altered[7]["events"] if e == reject)
        event[4] = "SESSION_REPLAY"
        with self.assertRaisesRegex(ValueError, "rejection binding"):
            protocol.verify(state, altered, wires)
