"""Rebuild one participant at a time from its adjacent opening history."""
from contextlib import ExitStack
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from run15 import Opening, TOTAL
import node15
from bcp.wire import decode_ethernet
from topology import PROFILE


def outgoing(config, kind):
    for row in config["local"]:
        if row[1] == config["node"]:
            raw = bytes.fromhex(row[3])
            frame = decode_ethernet(raw, PROFILE)[2]
            if frame.kind == kind:
                return row, frame
    raise AssertionError("missing outgoing fixture frame")


class Restore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openings = {}
        for source in (1, 2):
            stack = cls.enterClassContext(ExitStack())
            lab = Opening(source, "final", stack)
            paths, _ = lab.admit(bytes(TOTAL))
            cls.openings[source] = (lab, paths)

    def test_adjacent_replay_in_both_directions(self):
        for source, (lab, paths) in self.openings.items():
            nodes = tuple(paths[1]["nodes"])
            sessions = tuple(lab.session[a, b] for a, b in zip(nodes, nodes[1:]))
            for n in nodes:
                with self.subTest(source=source, node=n), ExitStack() as stack:
                    config = lab.provision(n, paths)
                    line = json.dumps(config, separators=(",", ":")).encode()+b"\n"
                    self.assertLessEqual(len(line), 250_000)
                    expected = [[t, a, b] for t, (a, b, _) in zip(lab.observed, lab.frames, strict=True)
                                if n in (a, b)]
                    self.assertEqual([row[:3] for row in config["local"]], expected)
                    self.assertEqual(config["opens"], [v.hex() for v in lab.opens] if n == source else [])
                    core, pin, seq = node15.restore(json.loads(line), stack)
                    self.assertIsNot(core, lab.cores[n])
                    self.assertEqual(core.local_nft, n)
                    self.assertEqual(core._floors, lab.cores[n]._floors)
                    self.assertEqual(core._sessions, lab.cores[n]._sessions)
                    self.assertEqual(seq, {b: v for (a, b), v in lab.sequence.items() if a == n})
                    self.assertEqual(pin.nodes, nodes)
                    self.assertEqual(pin.sessions, sessions)
                    self.assertEqual(pin.contexts, tuple(p["context"] for p in paths))
                    self.assertEqual((pin.point, pin.latest), (lab.snap.checkpoint, lab.view.latest.checkpoint))

    def refused(self, config):
        with ExitStack() as stack, self.assertRaises(ValueError):
            node15.restore(config, stack)

    def test_wrong_binding_and_private_sender_inputs(self):
        lab, paths = self.openings[2]
        nodes = paths[1]["nodes"]
        sender, relay, receiver = [lab.provision(nodes[i], paths) for i in (0, 3, 7)]
        for role in (sender, relay, receiver):
            conf = deepcopy(role)
            conf["contexts"][1] = "ae"*32
            self.refused(conf)
            self.refused(dict(role, contexts=role["contexts"]+["ef"*32]))
            self.refused(dict(role, checkpoint="00"*80))
        self.refused(dict(sender, opens=[]))
        self.refused(dict(sender, opens=sender["opens"][::-1]))
        for role in (relay, receiver):
            self.refused(dict(role, opens=sender["opens"]))
        self.refused(dict(relay, local=sender["local"]))

    def test_missing_agreement_or_sequence_gap(self):
        lab, paths = self.openings[1]
        nodes = paths[1]["nodes"]
        relay = lab.provision(nodes[3], paths)
        for i in (2, 3):
            conf = deepcopy(relay)
            conf["sessions"][i] = "ab"*32
            self.refused(conf)
            link = set(nodes[i:i+2])
            local = [r for r in relay["local"] if set(r[1:3]) != link or
                     decode_ethernet(bytes.fromhex(r[3]), PROFILE)[2].kind > 3]
            self.refused(dict(relay, local=local))
        # A missing ROUTE leaves a later sequence of 2. A missing final
        # RECEIPT leaves no later frame from which to detect the gap.
        for kind in (4, 6):
            row, _ = outgoing(relay, kind)
            self.refused(dict(relay, local=[r for r in relay["local"] if r is not row]))

    def test_outgoing_signatures_and_immutable_data(self):
        lab, paths = self.openings[1]
        for kind, immutable in ([(k, False) for k in range(1, 7)]+[(5, True), (6, True)]):
            with self.subTest(kind=kind, immutable=immutable):
                config = lab.provision(paths[1]["nodes"][3], paths)
                row, frame = outgoing(config, kind)
                raw = bytearray.fromhex(row[3])
                # The hop signature covers the immutable digest. Alter the
                # embedded source signature while preserving that digest.
                index = len(raw)-len(frame.body)+len(frame.fields["immutable"])-1 if immutable else -1
                raw[index] ^= 1
                row[3] = raw.hex()
                self.refused(config)


GRANT = b'{"op":"grant","lane":1,"until":6700000}\n'
REPLY = dict(op="granted", at=2_510_000, lane=1, until=6_700_000)


def wire(value):
    return json.dumps(value).encode()+b"\n"


class GrantFile(unittest.TestCase):
    def test_split_reply_on_private_channel(self):
        for at in (2_200_000, 3_999_999):
            value = dict(REPLY, at=at)
            data = wire(value)
            with patch.object(node15, "os") as pipe:
                pipe.write.return_value = len(GRANT)
                pipe.read.side_effect = [data[:5], data[5:-1], data[-1:]]
                self.assertEqual(node15.grant_file(41, 42), value)
                pipe.write.assert_called_once_with(41, GRANT)
                self.assertEqual([call.args[0] for call in pipe.read.call_args_list], [42]*3)

    def test_refusal_or_invalid_response(self):
        invalid = [wire(dict(REPLY, **change)) for change in (
            dict(op="expired"), dict(at=2_199_999), dict(at=4_000_000), dict(at=2_600_000.0),
            dict(lane=0), dict(lane=True), dict(until=6_700_000.0), dict(until=6_700_001),
            dict(extra=True))]
        for raw in invalid + [b"", wire(REPLY)[:-1], b" "*513, wire(REPLY)*2]:
            with self.subTest(data=raw), patch.object(node15, "os") as pipe:
                pipe.write.return_value = len(GRANT)
                pipe.read.side_effect = [raw, b""]
                with self.assertRaises(ValueError):
                    node15.grant_file(41, 42)
        with patch.object(node15, "os") as pipe:
            pipe.write.return_value = len(GRANT)-1
            with self.assertRaises(ValueError):
                node15.grant_file(41, 42)
            pipe.read.assert_not_called()
