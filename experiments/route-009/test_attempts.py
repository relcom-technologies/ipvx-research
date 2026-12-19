"""Portable slot vectors and positive conformance on the existing routing topology."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from node9 import AttemptCore, Router, SupersededAttempt, fixture
from bcp.core import Core
from attempts import Attempts
from profile8 import MODES, OMIT, best
from test_seven_nodes import simulate


class AttemptRules(unittest.TestCase):
    def test_vectors(self):
        spec = json.loads(Path(__file__).with_name("vectors.json").read_text())
        self.assertEqual(spec["schema"], "ROUTE-009/attempts/1")
        for case in spec["cases"]:
            slots = Attempts(spec["ports"])
            operations = dict(start=slots.start, check=slots.require, complete=slots.complete)
            for step in case["steps"]:
                with self.subTest(case=case["name"], step=step):
                    try:
                        operations[step["op"]](step["port"], step["reply"], step["binding"])
                        ok = True
                    except (KeyError, SupersededAttempt):
                        ok = False
                    self.assertIs(ok, step["ok"])

    def test_verified_reply_binding(self):
        # The superclass has verified the signed reply before this callback.
        fields = dict(initiator=1, responder=2, initiator_nonce=b"nonce", session=b"session")
        with patch.object(Core, "_match_hello") as match:
            for local, peer, reply, binding in ((1, 2, "challenge", b"nonce"),
                                                (2, 1, "confirm", b"session")):
                with self.subTest(local=local):
                    core = AttemptCore(None, local, None, None, None)
                    core.attempts = Attempts([peer, 3])
                    core.attempts.start(peer, reply, binding)
                    core.ingress = 3
                    with self.assertRaises(SupersededAttempt):
                        core._match_hello(fields, 1.0)
                    core.ingress = peer
                    core.attempts.start(peer, reply, b"other")
                    with self.assertRaises(SupersededAttempt):
                        core._match_hello(fields, 1.0)
                    match.assert_not_called()
                    core.attempts.start(peer, reply, binding)
                    core._match_hello(fields, 1.0)
                    match.assert_called_once_with(fields, 1.0)
                    core.attempts.require(peer, reply, binding)
                    match.reset_mock()

    def test_install_boundary(self):
        # Symbolic fields at the admission boundary. No wire frames or keys.
        for local, peer, expected, token in ((1, 2, "challenge", b"h"), (2, 1, "confirm", b"s")):
            with self.subTest(local=local), patch.object(Core, "_admit") as install:
                core = AttemptCore(None, local, None, None, None)
                core.attempts = Attempts([peer])
                fields = dict(initiator=1, responder=2, initiator_nonce=b"h", session=b"s")
                core.attempts.start(peer, expected, b"different")
                with self.assertRaises(SupersededAttempt):
                    core._admit(fields, 1.0, 100)
                install.assert_not_called()
                core.attempts.require(peer, expected, b"different")

                core.attempts.start(peer, expected, token)
                install.side_effect = ValueError("unavailable session")
                with self.assertRaisesRegex(ValueError, "unavailable session"):
                    core._admit(fields, 1.0, 100)
                core.attempts.require(peer, expected, token)
                install.side_effect = None
                core._admit(fields, 1.0, 100)
                install.assert_called_with(fields, 1.0, 100)
                with self.assertRaises(SupersededAttempt):
                    core.attempts.require(peer, expected, token)

    def test_retained_handshakes(self):
        from capture_replay import replay
        expected = json.loads(Path(__file__).with_name("replay.json").read_text())
        self.assertEqual(set(expected), set(MODES))
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertEqual(replay(mode), expected[mode])

    def test_routing_exchanges(self):
        # The existing event queue runs the real single-threaded router against
        # in-memory ports. Every trial includes startup, recovery and delivery.
        for mode in MODES:
            with self.subTest(mode=mode):
                sender, _, kind, count = OMIT[mode]
                router = fixture(f"{sender},{kind},{count}", Router)
                _, rows, _ = simulate(mode, router=router)
                self.assertEqual(len(rows), 42)
                events = [e for row in rows.values() for e in row["events"]]
                self.assertEqual(sum(e[1] == "loss" for e in events), count)
                self.assertFalse(any(e[1] == "superseded" for e in events))
                for endpoint in (1, 2):
                    local = rows[endpoint]["events"]
                    choices = [tuple(e[4:]) for e in local if e[1] == "choose" and e[3] == 5]
                    self.assertEqual(choices, [best(mode, endpoint, j) for j in range(4)])
                    self.assertEqual(sum(e[1] == "deliver" for e in local), 6)
