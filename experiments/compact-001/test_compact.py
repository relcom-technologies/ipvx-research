from dataclasses import replace
import json
from statistics import median
from pathlib import Path
import sys
import unittest

from bcp import build
from bcp.wire import Reject, decode, digest
from compact import Context, Receiver
from sizes import sizes

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "bcp"))
from fixtures import BY_ID, MONO, NOW, PROFILE, core_for, encryption, signing

CLOCK = dict(now=NOW, monotonic=MONO, clock_trusted=True)


class Compact(unittest.TestCase):
    def setUp(self):
        v = BY_ID["V06-DATA-A-R"]
        self.raw = bytes.fromhex(v["bcp_hex"])
        self.frame = decode(self.raw, PROFILE)
        self.mac = bytes.fromhex(v["ethernet_hex"])[6:12]
        self.context = Context.from_frame(self.frame)
        self.rx = Receiver(core_for(v))
        self.addCleanup(self.rx.core.journal.close)

    def fresh(self):
        f = self.frame.fields
        s = self.rx.core.state.packet
        return build.packet(PROFILE, 5, s.checkpoint, s.nodes[1], s.nodes[2], s.connections[f["rule"]],
                            digest(b"next message"), digest(b"another packet"), b"new payload", f["path"],
                            f["edges"], f["session"], 2, 0, signing(1), signing(1),
                            encryption(2).public_key(), issued=NOW, expires=NOW+60).encode()

    def install(self):
        self.assertEqual(self.rx.full(self.mac, self.raw, **CLOCK).action, "FORWARD")
        self.assertEqual(list(self.rx.entries), [self.context.identity])

    def test_exact_reconstruction_of_all_public_packet_vectors(self):
        count = 0
        for label, v in BY_ID.items():
            if not label.startswith("V"):
                continue
            raw = bytes.fromhex(v["bcp_hex"])
            frame = decode(raw, PROFILE)
            if frame.kind < 5:
                continue
            context = Context.from_frame(frame)
            packed = context.pack(raw)
            self.assertEqual(len(raw)-len(packed), 384+72*len(frame.fields["path"]))
            self.assertEqual(context.expand(packed), raw)
            count += 1
        self.assertEqual(count, 9)

    def test_fresh_record_and_replay(self):
        self.install()
        raw = self.fresh()
        record = self.context.pack(raw)
        result = self.rx.receive(self.mac, record, **CLOCK)
        self.assertEqual(result.action, "FORWARD")
        self.assertEqual(result.frame.encode(), raw)
        with self.assertRaisesRegex(Reject, "SESSION_REPLAY"):
            self.rx.receive(self.mac, record, **CLOCK)

    def test_wrong_mac_and_bad_signature_cannot_consume_fresh_sequence(self):
        self.install()
        record = self.context.pack(self.fresh())
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.rx.receive(b"x"*6, record, **CLOCK)
        for pos in (43, 44, 156, 188, -65, -1):
            changed = bytearray(record)
            changed[pos] ^= 16
            with self.assertRaises(Reject):
                self.rx.receive(self.mac, bytes(changed), **CLOCK)
        self.assertEqual(self.rx.receive(self.mac, record, **CLOCK).action, "FORWARD")

    def test_restart_expiry_and_unknown_context(self):
        self.install()
        record = self.context.pack(self.fresh())
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            Receiver(self.rx.core).receive(self.mac, record, **CLOCK)
        with self.assertRaisesRegex(Reject, "EXPIRED"):
            self.rx.receive(self.mac, record, **dict(CLOCK, monotonic=MONO+300))
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.rx.receive(self.mac, record[:4]+bytes(32)+record[36:], **CLOCK)

    def test_bad_full_frame_never_seeds_context(self):
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.rx.full(self.mac, self.raw[:-1]+bytes([self.raw[-1]^1]), **CLOCK)
        self.assertEqual(self.rx.entries, {})

    def test_cached_path_still_requires_latest_rights(self):
        self.install()
        record = self.context.pack(self.fresh())
        view = self.rx.core.state
        cp = replace(view.latest.checkpoint, number=view.latest.checkpoint.number+1,
                     block_hash=digest(b"next"), state_root=digest(b"withdrawn"))
        changed = replace(view.latest, checkpoint=cp, connections={})
        self.rx.core.state = replace(view, latest=changed)
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.rx.receive(self.mac, record, **CLOCK)

    def test_original_mtu_remains_binding(self):
        with self.assertRaisesRegex(Reject, "PACKET_TOO_LARGE"):
            self.context.expand(self.context.pack(self.raw)+bytes(539))

    def test_sizes_and_measured_sample_summary(self):
        for n in range(2, 9):
            single = sizes(n, 128, 1)
            self.assertEqual(single["full_path_bytes"], single["compact_path_bytes"])
            self.assertEqual(sizes(n, single["max_plaintext"], 2)["full"], 1500)
            with self.assertRaises(ValueError):
                sizes(n, single["max_plaintext"]+1, 2)
        report = json.loads(Path(__file__).with_name("result.json").read_bytes())
        n = report["packets"]
        expected = sizes(report["path_nodes"], report["plaintext_bytes_each"], n)
        for mode, result in report["results"].items():
            self.assertEqual(result["input_bytes"] * expected["hops"], expected[mode+"_path_bytes"])
            samples = result["samples"]
            self.assertEqual(len(samples), report["rounds"])
            cpu = median(row["cpu_ns"] for row in samples)
            wall = median(row["wall_ns"] for row in samples)
            self.assertEqual(result["cpu_us_per_frame"], round(cpu/n/1000, 3))
            self.assertEqual(result["median_batch_ms"], round(wall/1e6, 3))
            self.assertEqual(result["frames_per_s"], round(n*1e9/wall))
