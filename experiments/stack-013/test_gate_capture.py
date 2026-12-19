"""Replay the two recorded STACK-013 runs and challenge the evidence offline."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from verify_gate import PATTERNS, verify, verify_packets
from packet_check import A, B, S, active, build, datagram, ethernet, mac, message_id, signing
from bcp.wire import decode_ethernet

ROOT = Path(__file__).resolve().parent/"evidence"
RECORDED_GO = "7d36675510bfe4e63e1d69b8fecfad9a92c52b4360fcee41ea6848c39ec23ce1"


def trace(case):
    data = (ROOT/"python"/(case+".pcap")).read_bytes()
    return data, verify_packets(data, case)


class GateCapture(unittest.TestCase):
    def test_recorded_runs(self):
        for worker in ("python", "go"):
            with self.subTest(worker=worker):
                folder = ROOT/worker
                report = json.loads((folder/"report.json").read_bytes())
                # Only this archived trial has a prescribed Go binary.
                if worker == "go":
                    self.assertEqual(report["port_sha256"], RECORDED_GO)
                self.assertEqual({p.stem for p in folder.glob("*.pcap")}, set(PATTERNS))
                self.assertEqual(verify(folder, worker), dict(
                    worker=worker, cases=9, frames=100, octets=56764,
                    admitted=12, delivered=6, delivered_frame_bytes=6162))

    def copy_run(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for path in (ROOT/"python").iterdir():
            (folder/path.name).write_bytes(path.read_bytes())
        return folder, json.loads((folder/"report.json").read_bytes())

    def test_report_values_and_types(self):
        folder, original = self.copy_run()
        for path, replacement in (
                (("no_ip",), 1), (("independent_operators",), 0),
                (("port_sha256",), RECORDED_GO),
                (("cases", "late", "frames"), 9.0),
                (("cases", "late", "decisions", "checked_admissions"), True),
                (("cases", "late", "c99_kinds", "5"), 2),
                (("cases", "late", "link_deltas", "ix42", -1), 1),
                (("cases", "conflict-after", "decisions", "observations", 3, "decision"), "ACTIVE")):
            report = deepcopy(original)
            obj = report
            for k in path[:-1]:
                obj = obj[k]
            obj[path[-1]] = replacement
            (folder/"report.json").write_text(json.dumps(report), encoding="ascii")
            with self.subTest(path=path), self.assertRaises(ValueError):
                verify(folder, "python")

    def test_rehashed_bad_signature(self):
        folder, report = self.copy_run()
        path = folder/"install-before.pcap"
        data = bytearray(path.read_bytes())
        data[24+16+14+44+40] ^= 1  # First signed HELLO nonce.
        path.write_bytes(data)
        report["cases"]["install-before"]["sha256"] = sha256(data).hexdigest()
        (folder/"report.json").write_text(json.dumps(report), encoding="ascii")
        with self.assertRaises(ValueError):
            verify(folder, "python")

    def test_extra_or_missing_output_and_tied_timestamps(self):
        limit, frames = trace("limit")
        # A complete valid send at the deadline is an extra output one second later.
        with self.assertRaises(ValueError):
            verify_packets(limit, "late")
        with self.assertRaises(ValueError):
            verify_packets(limit[:-(16+len(frames[-1]))], "limit")
        pos = 24+16+len(frames[0])
        with self.assertRaises(ValueError):
            verify_packets(limit[:pos]+limit[24:32]+limit[pos+8:], "limit")

    def test_cross_session_frames_and_repeats(self):
        case = "install-before"
        raw, frames = trace(case)
        _, other = trace("install-after")
        for i in (0, 1, 2, 6, 7, 8, 9, 10):
            with self.subTest(frame=i), self.assertRaises(ValueError):
                verify_packets(raw.replace(frames[i], other[i], 1), case)
        with self.assertRaises(ValueError):
            verify_packets(raw.replace(frames[9], frames[8], 1), case)

    def test_valid_hop_signature_for_wrong_input(self):
        raw, frames = trace("install-before")
        profile = active().profile
        first = decode_ethernet(frames[8], profile)[2]
        outgoing = decode_ethernet(frames[10], profile)[2].fields
        wrong = build.rewrap(first, outgoing["session"], outgoing["sequence"], 1,
                             signing(b"device")[S-1])
        altered = raw.replace(frames[10], ethernet(mac(B), mac(S), wrong.encode()), 1)
        with self.assertRaises(ValueError):
            verify_packets(altered, "install-before")

    def test_wrong_encryption_key_without_egress(self):
        # Even a blocked ingress has to decrypt as the fixture datagram at B.
        raw, frames = trace("late")
        state = active()
        f = decode_ethernet(frames[-1], state.profile)[2].fields
        key = signing(b"device")[A-1]
        clear = datagram(b"x"*16, b"STACK-012")
        wrong = build.packet(state.profile, 5, state.checkpoint, state.nodes[A], state.nodes[B],
                             state.connections[f["rule"]], message_id(clear), f["packet"], clear,
                             f["path"], f["edges"], f["session"], f["sequence"], 0, key, key,
                             X25519PublicKey.from_public_bytes(state.nodes[A].encryption_key),
                             issued=f["issued"], expires=f["expires"])
        altered = raw.replace(frames[-1], ethernet(mac(S), mac(A), wrong.encode()), 1)
        with self.assertRaisesRegex(ValueError, "DATA authentication"):
            verify_packets(altered, "late")
