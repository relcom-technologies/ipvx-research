"""Offline checks for STREAM-004 signed permission changes."""
from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policy import Gate, PUBLIC, issue, rights, synthetic
from bcp.state import StateView
from bcp.wire import Reject
from topology import NOW, PROFILE, connection, path, state, state_root


PAIR = tuple(sha256(bytes([i])).digest() for i in range(2))
BASE = state().packet.checkpoint.encode()
ISSUER = Ed25519PrivateKey.from_private_bytes(sha256(b"IPvX/STREAM-004/issuer").digest())
DECISIONS = {"base": (True, True), "keep": (True, True),
             "data": (False, True), "ack": (True, False)}


def sign(body):
    return body+ISSUER.sign(b"IPvX/STREAM-004/revision\0"+body)


def flip(raw, offset):
    return raw[:offset]+bytes([raw[offset] ^ 1])+raw[offset+1:]


class PolicyTests(unittest.TestCase):
    def test_signed_vectors(self):
        self.assertEqual(PUBLIC, ISSUER.public_key().public_bytes_raw())
        for source, mode, expected in (
                (1, "base", "1f55515a8db047086f1df198167c50a55aa7e52fb39d92f9fc3d177a50057cf9"),
                (1, "data", "1983ebfb8965f3a97885f853460f1e9ef667b8e1d9870034f6db9573e3e71f5b"),
                (2, "keep", "a1df01f5728e8b64d963f0b598143457c71e93e1b8bcebecf09b82eb04c5ed42"),
                (2, "ack", "299b73c31e01f24a4fb0c88c301a0d32f3e10fa899472e4ba5faa07f7b8a3cd7")):
            raw = issue(source, PAIR, mode)
            self.assertEqual(len(raw), 415)
            self.assertEqual(raw, sign(raw[:351]))
            self.assertEqual(sha256(raw).hexdigest(), expected)

    def test_changes_only_requested_rule(self):
        for source in (1, 2):
            for mode, decision in DECISIONS.items():
                with self.subTest(source=source, mode=mode):
                    view = synthetic(source, mode)
                    view.check(PROFILE, state().packet.checkpoint, NOW)
                    self.assertEqual(rights(source, mode), decision*2)
                    self.assertEqual(view.packet, state().packet)
                    if mode == "base":
                        self.assertEqual(view.latest, view.packet)
                        continue
                    latest, packet = view.latest, view.packet
                    rules = dict(packet.connections)
                    for a, allowed in zip((source, 3-source), decision):
                        key = connection(a, 3-a)
                        if not allowed:
                            rules[key] = replace(rules[key], status=2, version=2)
                    root = state_root(packet.nodes, packet.edges, rules)
                    block = sha256(packet.checkpoint.block_hash+root).digest()
                    point = replace(packet.checkpoint, number=2, state_root=root, block_hash=block)
                    self.assertEqual(latest, replace(packet, connections=rules, checkpoint=point))

    def test_checks_open_routes_and_propagates_unexpected_rejections(self):
        original = StateView.authorize_path
        with patch.object(StateView, "authorize_path", autospec=True, side_effect=original) as auth:
            self.assertEqual(rights(2, "ack"), (True, False)*2)
        calls = [(c.args[1], c.kwargs["traffic"], c.kwargs["size"]) for c in auth.call_args_list]
        primary, alternate = path(3, 0, 2), path(23, 0, 2)
        self.assertEqual(calls, [(primary, 0, 1308), (primary[::-1], 1, 60),
                                 (alternate, 0, 1308), (alternate[::-1], 1, 60)])
        with patch.object(StateView, "authorize_path", side_effect=Reject("KEY_REVOKED")):
            with self.assertRaisesRegex(Reject, "KEY_REVOKED"):
                rights(1, "data")
        with patch.object(StateView, "check", side_effect=Reject("STATE_CONFLICT")):
            with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
                issue(1, PAIR, "keep")

    def rejected(self, gate, raw):
        before = (gate.revision, gate.allowed)
        with self.assertRaises(ValueError):
            gate.install(raw)
        self.assertEqual((gate.revision, gate.allowed), before)

    def test_sequencing_conflicts_and_replay(self):
        for source in (1, 2):
            messages = {m: issue(source, PAIR, m) for m in DECISIONS}
            for mode in ("keep", "data", "ack"):
                gate = Gate(source, PAIR, BASE, PUBLIC)
                self.assertEqual((gate.revision, gate.allowed), (0, False))
                self.rejected(gate, messages[mode])
                self.assertEqual(gate.install(messages["base"]), "base")
                self.assertEqual((gate.revision, gate.allowed), (1, True))
                self.rejected(gate, messages["base"])
                self.assertEqual(gate.install(messages[mode]), mode)
                self.assertEqual((gate.revision, gate.allowed), (2, mode == "keep"))
                for msg in messages.values():
                    self.rejected(gate, msg)

    def test_length_signature_domain_and_pins(self):
        raw = issue(1, PAIR, "base")
        gate = Gate(1, PAIR, BASE, PUBLIC)
        for offset in range(415):
            self.rejected(gate, raw[:offset])
            self.rejected(gate, flip(raw, offset))
        for bad in (None, bytearray(raw), raw+b"\0", raw[:351]+ISSUER.sign(raw[:351])):
            self.rejected(gate, bad)
        self.rejected(Gate(1, PAIR, BASE, flip(PUBLIC, 0)), raw)
        self.rejected(Gate(1, PAIR[::-1], BASE, PUBLIC), raw)
        self.rejected(Gate(2, PAIR, BASE, PUBLIC), raw)
        self.assertEqual(gate.install(raw), "base")

    def test_signed_but_inconsistent_projections(self):
        gate = Gate(1, PAIR, BASE, PUBLIC)
        base = issue(1, PAIR, "base")
        keep = issue(1, PAIR, "keep")[:351]
        data = issue(1, PAIR, "data")[:351]
        ack = issue(1, PAIR, "ack")[:351]
        self.rejected(gate, sign(base[:189]+keep[189:]))
        self.rejected(gate, sign(base[:269]+data[269:]))
        gate.install(base)
        for offset in (0, 4, 36, 116, 117, 149, 188, 196, 197, 229, 268, 269, 308, 309, 310, 349, 350):
            with self.subTest(offset=offset):
                self.rejected(gate, sign(flip(data, offset)))
        for bad in (data[:310]+ack[310:], data[:269]+keep[269:], keep[:269]+data[269:],
                    data[:269]+data[310:]+data[269:310], keep[:269]+bytes(82)):
            self.rejected(gate, sign(bad))
        self.assertEqual(gate.install(sign(data)), "data")

    def test_invalid_inputs(self):
        for source in (True, 0, 3):
            with self.assertRaises(ValueError):
                synthetic(source, "base")
        with self.assertRaises(ValueError):
            synthetic(1, "other")
        for pair in ((PAIR[0],)*2, (bytes(32), PAIR[1]), PAIR[:1], (b"x", PAIR[1])):
            with self.assertRaises(ValueError):
                issue(1, pair, "base")
            with self.assertRaises(ValueError):
                Gate(1, pair, BASE, PUBLIC)
        for point in (BASE[:-1], flip(BASE, 7), flip(BASE, 8), flip(BASE, 40), flip(BASE, 79)):
            with self.assertRaises(ValueError):
                Gate(1, PAIR, point, PUBLIC)


if __name__ == "__main__":
    unittest.main()
