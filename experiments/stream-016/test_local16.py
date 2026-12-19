"""Verify signed local revisions on fresh restored STREAM-015 relay cores."""
from contextlib import ExitStack
from copy import copy
from dataclasses import replace
import unittest
from unittest.mock import patch

import local16
from local16 import Local, issue, policy
from node15 import restore
from run15 import Opening, TOTAL
from topology import PROFILE, connection, edge, state_root
from bcp.wire import digest


AT = 2_500_000
RELEASE = ("RELEASE", [True, True])
DECISIONS = {
    "keep": ("STALE_SCOPE", [True, True]),
    "data": ("POLICY_DENIED", [False, True]),
    "ack": ("POLICY_DENIED", [True, False]),
}


class LocalPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.configs = {}
        for source in (1, 2):
            with ExitStack() as stack:
                lab = Opening(source, "final", stack)
                paths, _ = lab.admit(bytes(TOTAL))
                for i in (3, 4):
                    cls.configs[source, i] = lab.provision(paths[1]["nodes"][i], paths)

    def relay(self, source=1, index=4):
        core, pin, _ = restore(self.configs[source, index], self.enterContext(ExitStack()))
        return Local(core, pin, issue(source, pin.contexts, "base"))

    def rejected(self, local, raw):
        view, gate, current = local.core.state, local.gate, local.raw
        rev = gate.revision
        with self.assertRaises(ValueError):
            local.observe(raw, AT+1)
        self.assertTrue(local.failed)
        self.assertIs(local.core.state, view)
        self.assertIs(local.gate, gate)
        self.assertEqual((gate.revision, local.raw), (rev, current))
        # A retained old gate must never provide authority after a failed read.
        with self.assertRaises(ValueError):
            local.decide(AT+2)
        with self.assertRaises(ValueError):
            local.observe(current, AT+3)

    def test_signed_changes_in_both_orientations(self):
        for source in (1, 2):
            for mode, expected in DECISIONS.items():
                with self.subTest(source=source, mode=mode):
                    local = self.relay(source, 3 if mode == "ack" else 4)
                    pin = local.pin
                    base = issue(source, pin.contexts, "base")
                    floors = dict(local.core._floors)
                    self.assertEqual(local.decide(AT), RELEASE)
                    self.assertEqual(local.observe(base, AT), RELEASE)
                    self.assertEqual(local.gate.revision, 1)
                    raw = issue(source, pin.contexts, mode)
                    fields = policy.BODY.unpack(raw[:-64])
                    self.assertEqual(fields[:7], (b"IXR4", PROFILE, pin.point.encode(),
                                                 source, *pin.contexts, 2))
                    self.assertEqual(fields[8], connection(source, 3-source))
                    self.assertEqual(fields[11], connection(3-source, source))
                    self.assertEqual(local.observe(raw, AT+1), expected)
                    self.assertEqual(local.observe(raw, AT+2), expected)
                    self.assertEqual(local.decide(5_100_000), expected)
                    self.assertEqual(local.gate.revision, 2)
                    self.assertEqual(local.gate.allowed, mode == "keep")
                    snap = local.core.state.latest
                    self.assertEqual(snap.checkpoint.encode(), fields[7])
                    self.assertEqual(state_root(snap.nodes, snap.edges, snap.connections),
                                     snap.checkpoint.state_root)
                    self.assertEqual(local.core.state.packet.checkpoint, pin.point)
                    self.assertEqual(local.core._floors, floors)

    def test_withheld_notice_cannot_change_another_participant(self):
        for source in (1, 2):
            seen, missed = self.relay(source), self.relay(source, 3)
            self.assertEqual(seen.pin, missed.pin)
            withdrawal = issue(source, seen.pin.contexts, "data")
            self.assertEqual(seen.observe(withdrawal, AT), DECISIONS["data"])
            self.assertEqual(missed.observe(missed.raw, 5_100_000), RELEASE)
            self.assertEqual((seen.gate.revision, missed.gate.revision), (2, 1))

    def test_rollback_and_conflicting_successor_fail_closed(self):
        for mode, replacement in (("keep", "base"), ("data", "base"), ("ack", "keep")):
            with self.subTest(mode=mode, replacement=replacement):
                local = self.relay()
                pair = local.pin.contexts
                self.assertEqual(local.observe(issue(1, pair, mode), AT), DECISIONS[mode])
                self.rejected(local, issue(1, pair, replacement))

    def test_invalid_signature_scope_or_encoding_confers_no_authority(self):
        local = self.relay()
        contexts = local.pin.contexts
        base = local.raw
        for wrong in (base[:-1]+bytes([base[-1] ^ 1]), issue(1, contexts[::-1], "base"),
                      issue(2, contexts, "base"), issue(1, contexts, "keep")):
            with self.assertRaises(ValueError):
                Local(local.core, local.pin, wrong)
        raw = issue(1, contexts, "data")
        for wrong in (raw[:-1], raw[:-1]+bytes([raw[-1] ^ 1]), bytearray(raw),
                      issue(2, contexts, "data"), issue(1, contexts[::-1], "data")):
            self.rejected(self.relay(), wrong)

    def test_packing_cannot_change_context_width_or_coerce_the_source(self):
        local = self.relay()
        a, b = local.pin.contexts
        view = local.core.state
        for pair in ((a+b"x", b), (a, b[:-1]), (a, b+b"x"), (a[:-1], b),
                     (bytearray(a), b), (a, a), (a, bytes(32)), (a,), (a, b, a)):
            with self.subTest(lengths=tuple(map(len, pair))), self.assertRaises(ValueError):
                issue(1, pair, "base")
        for source in (True, 1.0, 0, 3):
            with self.subTest(source=source), self.assertRaises(ValueError):
                local16.projection(view, source, (a, b))
        for name in ("packet", "latest"):
            snap = getattr(view, name)
            point = replace(snap.checkpoint, state_root=snap.checkpoint.state_root+b"x")
            altered = replace(view, **{name: replace(snap, checkpoint=point)})
            with self.subTest(snapshot=name), self.assertRaises(ValueError):
                local16.projection(altered, 1, (a, b))

    def test_one_monotonic_clock_for_reads_and_decisions(self):
        for observe in (False, True):
            with self.subTest(observe=observe):
                local = self.relay()
                self.assertEqual(local.decide(0), RELEASE)
                self.assertEqual(local.observe(local.raw, AT), RELEASE)
                self.assertEqual(local.decide(AT), RELEASE)
                self.assertEqual(local.observe(local.raw, AT), RELEASE)
                successor = issue(1, local.pin.contexts, "data")
                if observe:
                    self.assertEqual(local.decide(AT+1), RELEASE)
                else:
                    self.assertEqual(local.observe(local.raw, AT+1), RELEASE)
                with self.assertRaisesRegex(ValueError, "local clock"):
                    if observe:
                        local.observe(successor, AT)
                    else:
                        local.decide(AT)
                self.assertEqual(local.gate.revision, 1)
                with self.assertRaises(ValueError):
                    local.decide(AT+2)
        for at in (-1, True, 1.0):
            with self.subTest(at=at), self.assertRaisesRegex(ValueError, "local clock"):
                self.relay().decide(at)

    def test_unprojected_changes_cannot_release_or_be_overwritten(self):
        def altered(snap, key):
            edges = dict(snap.edges)
            edges[key] = replace(edges[key], cost=edges[key].cost+1)
            return replace(snap, edges=edges)

        for names in (("packet",), ("latest",), ("packet", "latest")):
            for operation in ("decide", "observe", "advance"):
                with self.subTest(names=names, operation=operation):
                    local = self.relay()
                    view = local.core.state
                    # A different off-path edge leaves both rights unchanged.
                    # Changing both snapshots together also hides an on-path cost change.
                    key = edge(1, 3) if len(names) == 1 else edge(*local.pin.nodes[3:5])
                    changes = {name: altered(getattr(view, name), key) for name in names}
                    local.core.state = replace(view, **changes)
                    self.assertEqual(local16.rights(local.core.state, local.pin, AT), [True, True])
                    if operation == "decide":
                        with self.assertRaisesRegex(ValueError, "local state changed"):
                            local.decide(AT)
                        self.assertTrue(local.failed)
                    else:
                        raw = local.raw if operation == "observe" else issue(1, local.pin.contexts, "ack")
                        self.rejected(local, raw)

        local = self.relay()
        successor = issue(1, local.pin.contexts, "keep")
        self.assertEqual(local.observe(successor, AT), DECISIONS["keep"])
        view = local.core.state
        local.core.state = replace(view, latest=altered(view.latest, edge(1, 3)))
        self.rejected(local, successor)

    def test_validly_signed_false_root_is_not_local_state(self):
        local = self.relay(2)
        view = local16.state(2, "data")
        root = digest(b"unrelated registry content")
        point = replace(view.latest.checkpoint, state_root=root,
                        block_hash=digest(view.packet.checkpoint.block_hash+root))
        false_view = replace(view, latest=replace(view.latest, checkpoint=point))
        with patch.object(local16, "state", return_value=false_view):
            raw = issue(2, local.pin.contexts, "data")
        # The signed projection alone passes the issuer and predecessor checks.
        self.assertEqual(copy(local.gate).install(raw), "data")
        self.rejected(local, raw)

    def test_divergence_and_lost_session_block_release(self):
        for change in ("projected", "edge", "session"):
            with self.subTest(change=change):
                local = self.relay()
                core, pin = local.core, local.pin
                latest = core.state.latest
                if change == "projected":
                    rules = dict(latest.connections)
                    rule = connection(1, 2)
                    rules[rule] = replace(rules[rule], status=2)
                    core.state = replace(core.state, latest=replace(latest, connections=rules))
                elif change == "edge":
                    edges = dict(latest.edges)
                    rule = edge(*pin.nodes[3:5])
                    edges[rule] = replace(edges[rule], status=2)
                    core.state = replace(core.state, latest=replace(latest, edges=edges))
                else:
                    del core._sessions[pin.sessions[3]]
                self.rejected(local, local.raw)
