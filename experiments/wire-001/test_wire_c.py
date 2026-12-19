"""Compare structure and borrowed field values, never equate parse with admission."""
from collections import Counter
import csv
import ctypes as c
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from bcp.wire import Reject, decode_ethernet
from runners.bcp02.pcap import frames

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
F = ROOT / "experiments/bcp02-net-001-f/raw/run/captures"
PROFILE_F = bytes.fromhex("9d86b1973f3f71fcfd3c3fa5d535e13348af9cccbe3c25abfa3dc837b90cf595")
VECTORS = json.loads((ROOT / "docs/proposals/bcp-0.2/vectors.json").read_bytes())
PROFILE = bytes.fromhex(VECTORS["profile_id_hex"])


class View(c.Structure):
    _fields_ = [("checkpoint", c.c_void_p), ("session", c.c_void_p), ("nodes", c.c_void_p*8),
                ("ciphertext", c.c_void_p), ("sequence", c.c_uint64), ("ciphertext_size", c.c_uint16),
                ("kind", c.c_uint8), ("node_count", c.c_uint8), ("hop", c.c_uint8)]


class Decoder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.binary = cls.work / "capture"
        lib = cls.work / ("ipvx.dylib" if sys.platform == "darwin" else "ipvx.so")
        cc = ["cc", "-std=c99", "-pedantic", "-Wall", "-Wextra", "-Werror", "-O2"]
        subprocess.run(cc + ["-ffreestanding", "-c", "ipvx.c", "-o", cls.work/"ipvx.o"], cwd=HERE, check=True)
        mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
        subprocess.run(cc + [mode, "-fPIC", "ipvx.c", "-o", lib], cwd=HERE, check=True)
        subprocess.run(cc + ["ipvx.c", "capture.c", "-o", cls.binary], cwd=HERE, check=True)
        cls.lib = c.CDLL(str(lib))
        cls.lib.ipvx_parse.argtypes = [c.c_void_p, c.c_size_t, c.c_void_p, c.POINTER(View)]
        cls.lib.ipvx_parse.restype = c.c_int
        cls.lib.ipvx_initiator_nonce.argtypes = [c.POINTER(View)]
        cls.lib.ipvx_initiator_nonce.restype = c.c_void_p

    def compare(self, raw, profile=PROFILE):
        # Exercise an unaligned frame start. Holds storage alive until all
        # pointers have been checked for bounds, then compared by value.
        buf = c.create_string_buffer(b"!" + raw)
        start = c.addressof(buf)+1
        view = View()
        c.memset(c.byref(view), 255, c.sizeof(view))
        code = self.lib.ipvx_parse(start, len(raw), profile, c.byref(view))
        try:
            frame = decode_ethernet(raw, profile)[-1]
        except Reject as err:
            self.assertEqual(code, err.number, err.code)
            self.assertFalse(any((view.kind, view.node_count, view.hop, view.ciphertext_size, view.sequence,
                                  view.checkpoint, view.session, view.ciphertext, *view.nodes)))
            return code
        self.assertEqual(code, 0)
        def span(pointer, expected):
            if expected is None:
                self.assertIsNone(pointer)
                return
            self.assertTrue(pointer is not None and start <= pointer <= start+len(raw)-len(expected))
            self.assertEqual(c.string_at(pointer, len(expected)), expected)
        f = frame.fields
        self.assertEqual(view.kind, frame.kind)
        span(view.checkpoint, f["checkpoint"].encode())
        span(view.session, f.get("session"))
        span(self.lib.ipvx_initiator_nonce(c.byref(view)),
             f["nonce"] if frame.kind == 1 else f.get("initiator_nonce"))
        self.assertEqual(view.sequence, f.get("sequence", 0))
        self.assertEqual(view.hop, f.get("hop_index", 0))
        self.assertEqual(view.ciphertext_size, len(f.get("ciphertext", b"")))
        span(view.ciphertext, f.get("ciphertext"))
        nodes = ((f["node"],) if frame.kind == 1 else (f["initiator"], f["responder"])
                 if frame.kind < 4 else f["path"])
        self.assertEqual(view.node_count, len(nodes))
        for i in range(8):
            span(view.nodes[i], nodes[i].to_bytes(32, "big") if i < len(nodes) else None)
        return code

    def test_published_vectors_and_corrected_n29(self):
        cases = VECTORS["vectors"]
        self.assertEqual(len(cases), 50)
        for v in cases:
            with self.subTest(case=v["id"]):
                raw = bytes.fromhex(v["ethernet_hex"])
                self.compare(raw)
                if v["id"] == "N29-REQUEST-HASH":
                    corrected = json.loads((ROOT / "bcp/evidence/offline-checks.json").read_bytes())
                    body = bytes.fromhex(corrected["fixture_errata"]["corrected_bcp_hex"])
                    self.assertEqual(self.compare(raw[:14]+body), 0)

    def test_truncation_lengths_and_reserved_fields(self):
        for v in VECTORS["vectors"]:
            if v["expected"] != "ACCEPT":
                continue
            raw = bytes.fromhex(v["ethernet_hex"])
            for i in range(len(raw)):
                self.assertNotEqual(self.compare(raw[:i]), 0)
            for i in (0, 4, 6, 7, 8, 10, 12, 197, 212, 213, 282, 396, 397, 398, 399, 400, 402,
                      len(raw)-14-168, len(raw)-14-167):
                if i < len(raw)-14:
                    changed = bytearray(raw)
                    changed[14+i] ^= 255
                    self.compare(bytes(changed))
            self.assertNotEqual(self.compare(raw, bytes(32)), 0)

    def test_two_published_ethernet_captures(self):
        counts = Counter()
        for link, count in (("L1", 214), ("L2", 215)):
            p = F / link / "capture.pcap"
            result = subprocess.run([self.binary, PROFILE_F.hex(), p], check=True, capture_output=True, text=True)
            rows = list(csv.DictReader(io.StringIO(result.stdout)))
            with p.open("rb") as f:
                captured = list(frames(f))
            self.assertEqual((len(rows), len(captured)), (count, count))
            for (_, raw), row in zip(captured, rows):
                self.assertEqual(self.compare(raw, PROFILE_F), 0)
                self.assertEqual(int(row["bytes"]), len(raw))
                self.assertEqual(int(row["kind"]), raw[20])
                counts[int(row["kind"])] += 1
        self.assertEqual(counts, {1:29, 2:29, 3:29, 4:170, 5:51, 6:99, 7:22})

    def test_bad_capture_or_profile_is_never_success(self):
        p = F / "L1/capture.pcap"
        wrong = subprocess.run([self.binary, PROFILE.hex(), p], capture_output=True)
        self.assertEqual(wrong.returncode, 1)
        damaged = self.work / "partial.pcap"
        for data in (b"", p.read_bytes()[:24], p.read_bytes()[:-1]):
            damaged.write_bytes(data)
            bad = subprocess.run([self.binary, PROFILE_F.hex(), damaged], capture_output=True)
            self.assertEqual(bad.returncode, 2)
