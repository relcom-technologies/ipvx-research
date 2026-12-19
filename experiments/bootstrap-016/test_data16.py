"""Memory-only BCP checks using the signed BOOTSTRAP-016 history."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from data16 import audit, exercise
from bcp.core import Core
from network import rule
from rotation16 import make, verify_fourth
sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-014"))
from chain14 import chain


def _trial(source):
    relay = source+2
    public, actors, pair = make(source)
    history = {k: public[k] for k in ("local", "enrollment", "updates")}
    heads, frames, _, _ = chain(history, source, set())
    fourth = verify_fourth(bytes.fromhex(public["local"]), relay, bytes.fromhex(public["pin"]),
                           frames[3, relay], bytes.fromhex(public["fourth"]))
    return heads[3], fourth, actors, {**actors, relay: pair}


def _changed(encoded):
    return encoded[:-2] + f"{int(encoded[-2:], 16) ^ 1:02x}"


class FreshPath(unittest.TestCase):
    def test_delivery_requires_exact_plaintext(self):
        state, _, keys, _ = _trial(1)
        receive = Core.receive

        def altered(core, *args, **kwargs):
            decision = receive(core, *args, **kwargs)
            if decision.action == "DELIVER":
                return replace(decision, plaintext=b"different")
            return decision

        with patch.object(Core, "receive", altered), self.assertRaisesRegex(ValueError, "plaintext"):
            exercise(state, 3, 1, keys)

    def test_both_withdrawals_before_and_after_rotation(self):
        sessions, packets = set(), set()
        for source in (1, 2):
            relay = source+2
            third, fourth, old, new = _trial(source)
            for state, actors in ((third, old), (fourth, new)):
                for _ in range(2):
                    log = exercise(state, relay, source, actors)
                    self.assertEqual(log["delivered"], "DELIVER")
                    self.assertEqual(log["denied"], "NO_AUTHORIZED_ROUTE")
                    with patch("data16.Peer", side_effect=AssertionError("private peer in audit")):
                        result = audit(state, relay, source, json.loads(json.dumps(log)))
                    self.assertEqual(result["policy"], "POLICY_DENIED")
                    self.assertEqual(result["relay_epoch"], state.checkpoint.number-2)
                    self.assertEqual(result["handshakes"], 2)
                    self.assertEqual(result["route_frames"], 4)
                    self.assertEqual(result["data_frames"], 2)
                    self.assertFalse(result["plaintext_verified"])
                    self.assertTrue(sessions.isdisjoint(result["sessions"]))
                    sessions.update(result["sessions"])
                    self.assertNotIn(result["packet"], packets)
                    packets.add(result["packet"])
        self.assertEqual(len(sessions), 16)

    def test_each_key_and_edge_must_follow_relay_epoch(self):
        third, fourth, old, new = _trial(1)
        for pair in (old[3], (new[3][0], old[3][1]), (old[3][0], new[3][1])):
            with self.assertRaisesRegex(ValueError, "current device keys"):
                exercise(fourth, 3, 1, {**new, 3: pair})
        log = exercise(fourth, 3, 1, new)
        for src, dst in ((1, 3), (3, 1), (2, 3), (3, 2)):
            edge = rule(src, dst)
            stale = replace(fourth, edges={**fourth.edges, edge: third.edges[edge]})
            with self.assertRaisesRegex(ValueError, "POLICY_DENIED"):
                audit(stale, 3, 1, log)

    def test_previous_epoch_and_splicing(self):
        third, fourth, old, new = _trial(2)
        before = exercise(third, 4, 2, old)
        after = exercise(fourth, 4, 2, new)
        for snap, log in ((third, after), (fourth, before)):
            with self.assertRaises(ValueError):
                audit(snap, 4, 2, log)
        for field in ("setup", "ingress", "egress", "stream_id"):
            with self.assertRaises(ValueError):
                audit(fourth, 4, 2, {**after, field: before[field]})
        with self.assertRaises(ValueError):
            audit(fourth, 4, 1, after)
        with self.assertRaises(ValueError):
            audit(fourth, 3, 2, after)

    def test_every_frame_and_report_binding(self):
        _, state, _, keys = _trial(1)
        log = exercise(state, 3, 1, keys)
        for i in range(10):
            frames = log["setup"].copy()
            frames[i] = _changed(frames[i])
            with self.subTest(frame=i), self.assertRaises(ValueError):
                audit(state, 3, 1, dict(log, setup=frames))
        for field in ("ingress", "egress", "stream_id"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit(state, 3, 1, {**log, field: _changed(log[field])})
        for change in (dict(denied="DELIVER"), dict(delivered="NEW"), dict(extra=1),
                       dict(setup=log["setup"][:-1]), dict(ingress=log["ingress"].upper())):
            with self.assertRaises(ValueError):
                audit(state, 3, 1, {**log, **change})


if __name__ == "__main__":
    unittest.main()
