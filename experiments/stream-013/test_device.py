"""Check the C call boundary and compare the unscored exercise on this host."""
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import vectors


HERE = Path(__file__).resolve().parent
Byte = ctypes.c_uint8


class Device(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        library = Path(temp.name)/"rank.so"
        subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                        "-ffreestanding", "-fno-builtin", "-fPIC", "-shared", "-include", "rank.h", "rank.c",
                        "-o", library], cwd=HERE, check=True, timeout=60)
        cls.pick = ctypes.CDLL(str(library)).ipvx_pair
        cls.pick.restype = ctypes.c_int
        cls.pick.argtypes = [ctypes.POINTER(Byte), ctypes.c_size_t, ctypes.POINTER(Byte)]

    def read(self, raw):
        # Offset by one so that integer fields cannot rely on alignment.
        data = (Byte * (len(raw)+2)).from_buffer_copy(b"!" + raw + b"?")
        start = ctypes.cast(ctypes.byref(data, 1), ctypes.POINTER(Byte))
        output = (Byte * 7)(*([0xA5]*7))
        reply = ctypes.cast(ctypes.byref(output, 1), ctypes.POINTER(Byte))
        n = self.pick(start, len(raw), reply)
        self.assertIn(n, (0, 1, 5))
        self.assertEqual(bytes(data), b"!" + raw + b"?")
        self.assertEqual(output[0], 0xA5)
        self.assertEqual(bytes(output[1+n:]), b"\xA5"*(6-n))
        return bytes(output[1:1+n])

    def test_public_inputs(self):
        raw = (HERE/"cases.json").read_bytes()
        expected = json.loads((HERE/"expected.json").read_bytes())
        self.assertEqual(sha256(raw).hexdigest(), expected["cases_sha256"])
        for request, answer in zip(json.loads(raw)["cases"], expected["answers"], strict=True):
            with self.subTest(case=request["id"]):
                got = self.read(bytes.fromhex(request["bytes"]))
                self.assertEqual((request["id"], int(not got), got.hex()),
                                 (answer["id"], answer["exit"], answer["bytes"]))

    def test_cost_ceiling_at_each_hop_count(self):
        for hops in range(1, 8):
            ceiling = hops * (2**32-1)
            for cost, expected in ((ceiling-1, b"\x00"), (ceiling, b"\x00"), (ceiling+1, b"")):
                document = vectors.document(vectors.offer(*range(3, hops+2), cost=cost))
                self.assertEqual(self.read(document), expected)

    def test_size_limits_and_truncation(self):
        a = vectors.offer(3, 4, 5, 6, 7, 8)
        b = vectors.offer(9, 10, 11, 12, 13, 14)
        raw = vectors.document(a, b)
        self.assertEqual(self.read(raw), vectors.pair(0, 1))
        for end in range(len(raw)):
            self.assertEqual(self.read(raw[:end]), b"")
        maximum = vectors.document(*(vectors.offer(3, 4, 5, 6, 7, 8, mask=1, session=i)
                                     for i in range(255, 0, -1)), b)
        self.assertEqual(self.read(maximum), vectors.pair(254, 255))
        self.assertEqual(self.read(maximum+b"\x00"), b"")
        many = vectors.document(*(vectors.offer(session=i) for i in range(257)))
        self.assertEqual(self.read(many), b"")
