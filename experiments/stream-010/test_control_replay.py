"""Check the two renewal generations offline, without a worker or interface."""
from contextlib import ExitStack
from copy import deepcopy
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
from struct import pack
import unittest
from unittest.mock import patch

import audit10
import check_control
from policy import issue, synthetic
from topology import PEERS, state

revision = import_module("stream-009.revision")
from exchange import MemoryCircuit, OfflineControl


class Tap(MemoryCircuit):
    def begin(self, origin):
        self.capture = bytearray(check_control.HEADER)
        return super().begin(origin)

    def hop(self, a, b, raw):
        frame = super().hop(a, b, raw)
        self.capture += pack("<IIII", *divmod(self.wall[-1], 1_000_000), len(frame), len(frame))+frame
        return frame


class Lab(OfflineControl, revision.EthernetControl):
    """Keep the Ethernet profile, but use the in-memory clock and HELLO spacing."""


def fixture(source, mode):
    with ExitStack() as stack:
        lab = Lab(source, Tap(), stack)
        total = audit10.TOTAL
        lanes, _, _ = lab.prepare(total, audit10.checksum_for(total))
        for index in (0, 1):
            lab.renew(index)
        lab.install(issue(source, lab.contexts, mode))
        if mode == "keep":
            for index in (0, 1):
                lab.renew(index)
        return lab.report, bytes(lab.circuit.capture), lanes


def replay(report, capture, mode):
    files = {"control.json": json.dumps(report).encode(), "control.pcap": capture}

    def read(path, limit):
        if len(files[path.name]) > limit:
            raise ValueError("fixture too large")
        return files[path.name]

    with patch.object(check_control, "bounded", side_effect=read):
        return audit10.verify_control(Path("."), report["source"], audit10.TOTAL,
                                      sha256(audit10.object_bytes()).digest(),
                                      ixo3=audit10.opening, stream10=mode)


class ControlReplay(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError))

    def test_pinned_packet_and_changed_view_at_both_renewals(self):
        for source, mode in ((1, "keep"), (2, "data"), (1, "ack")):
            with self.subTest(source=source, mode=mode):
                report, capture, expected = fixture(source, mode)
                peers, selections = {}, []
                restore, choose = check_control.restore_setup, check_control.choose

                def setup(*args):
                    restored = restore(*args)
                    peers.update(restored[0])
                    return restored

                def select(core, **kwargs):
                    selections.append((core.state.latest.checkpoint.number, kwargs["size"]))
                    return choose(core, **kwargs)

                with patch.object(check_control, "restore_setup", side_effect=setup), \
                        patch.object(check_control, "choose", side_effect=select):
                    _, lanes = replay(report, capture, mode)
                self.assertTrue(lanes == expected)
                self.assertEqual(set(peers), set(PEERS))
                view = synthetic(source, mode)
                self.assertTrue(all(c.state == view and c.state.packet == state().packet
                                    for c in peers.values()))
                phases = [1, 1, 2] if mode == "keep" else [1, 1]
                self.assertEqual(selections, [(p, size) for p in phases for size in (144, 154, 144, 186)])

    def test_wrong_profile_order_or_signed_renewal(self):
        report, capture, _ = fixture(2, "keep")
        with self.assertRaisesRegex(ValueError, "revision grant count"):
            replay(report, capture, "data")
        with self.assertRaises(ValueError):
            replay(report, capture[:-1]+bytes([capture[-1] ^ 1]), "keep")
        with self.assertRaisesRegex(ValueError, "control deployment"):
            replay(dict(report, schema="STREAM-007/control/1"), capture, "keep")
        report["renewals"][2]["index"] = 1
        with self.assertRaisesRegex(ValueError, "revision grant order"):
            replay(report, capture, "keep")
        short, capture, _ = fixture(1, "ack")
        with self.assertRaisesRegex(ValueError, "revision grant count"):
            replay(short, capture, "keep")

    def test_worker_and_controller_order(self):
        # Only the boundaries needed by check_renewals after schedule verification.
        calls = [[2, {"Op": op}, us-1, {"us": us}, us+1] for op, us in
                 (("stale", 500), ("regrant", 700), ("probe", 800), ("release", 900))]
        run = dict(mode="keep", deadline=4_500_001, new_deadline=4_500_550,
                   issued_us=400, renewal_us=510, decided_us=690, calls=calls)
        control = dict(renewals=[dict(index=i%2, start_us=t, end_us=t+20)
                                 for i, t in enumerate((1, 100, 550, 630))])
        self.assertEqual(audit10.check_renewals(run, control),
                         dict(stale_us=100, decided_us=290, release_us=500))
        for change in (dict(renewal_us=500), dict(renewal_us=551), dict(decided_us=649),
                       dict(decided_us=700), dict(new_deadline=4_500_551)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit10.check_renewals(dict(run, **change), control)
        withdrawn = deepcopy(run)
        withdrawn["mode"] = "ack"
        del withdrawn["calls"][1]
        with self.assertRaisesRegex(ValueError, "renewed withdrawn permission"):
            audit10.check_renewals(withdrawn, dict(renewals=control["renewals"][:2]))
