"""Exercise the actual binding on both public and reseeded histories."""
from base64 import b64decode
from ctypes import create_string_buffer
import json
import os
from pathlib import Path
import unittest

from answer import answer
from binding import load
from generate import generate


LIB = os.environ.get("IPVX_RELAY")
HERE = Path(__file__).resolve().parent


@unittest.skipUnless(LIB, "set IPVX_RELAY to a trusted local build")
class Binding(unittest.TestCase):
    def test_published(self):
        self.assertEqual(answer(LIB, (HERE/"cases.json").read_bytes()),
                         (HERE/"oracle.json").read_bytes())

    def test_other_keys(self):
        for seed in ("11718be3ef078909220991e0542ac917676be726030586d2", "additional-control"):
            raw, reference = generate(seed)
            with self.subTest(seed=seed):
                self.assertEqual(answer(LIB, raw), reference)

    def test_null_buffers_and_bad_handles(self):
        lib = load(LIB)
        lib.ix_free(None)
        self.assertEqual(lib.ix_grant(None, 0, 100), 0)
        self.assertEqual(lib.ix_current(None, 0), 0)
        self.assertEqual(lib.ix_frame(None, 0, 0, None, 0, None, 0), 0)
        args = [0, 1, 1, bytes([1, 3, 4, 7, 13, 19, 22, 2]), b"x"*32, bytes(range(128))]
        for i in range(3, 6):
            with self.subTest(i=i):
                missing = args.copy()
                missing[i] = None
                self.assertIsNone(lib.ix_new(*missing))

    def test_overlapping_buffers_and_null_pointers(self):
        raw = json.loads((HERE/"cases.json").read_bytes())
        expected = json.loads((HERE/"oracle.json").read_bytes())
        case = next(c for c, result in zip(raw["cases"], expected["answers"], strict=True)
                    if len(c["ops"]) >= 2 and c["ops"][0][0] == "grant"
                    and c["ops"][1][0] == "frame" and type(result["results"][1]) is str)
        lib = load(LIB)
        _, when, side, b64, _ = case["ops"][1]
        data = b64decode(b64)
        buf = create_string_buffer(data, len(data))
        for src, dst in ((buf, buf), (None, buf), (buf, None)):
            r = lib.ix_new(case["lane"], case["index"], case["total"], bytes(case["nodes"]),
                           bytes.fromhex(case["context"]), bytes.fromhex(case["keys"]))
            self.assertTrue(r)
            try:
                self.assertEqual(lib.ix_grant(r, *case["ops"][0][1:]), 1)
                self.assertEqual(lib.ix_frame(r, side, when, src, len(data), dst, len(data)), 0)
                self.assertEqual(buf.raw, data)
                self.assertEqual(lib.ix_current(r, when), 0)
            finally:
                lib.ix_free(r)
