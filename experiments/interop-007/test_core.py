"""Exercise the actual binding on both public and reseeded histories."""
from base64 import b64decode
from ctypes import create_string_buffer
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from answer import answer
from binding import Relay, load
from generate import Corpus, History, generate


LIB = os.environ.get("IPVX_RELAY")
HERE = Path(__file__).resolve().parent
CONFIG = (1, 4, 43_520, bytes([1, 23, 24, 27, 33, 39, 42, 2]), b"x"*32, bytes(range(128)))


class LegacyLibrary(unittest.TestCase):
    def test_no_implicit_downgrade(self):
        legacy = Mock(spec=["ix_new", "ix_free"])
        with patch("binding.load", return_value=legacy):
            with Relay("old", *CONFIG):
                pass
            with self.assertRaisesRegex(ValueError, "lacks bounded creation"):
                Relay("old", *CONFIG, hard_until=4_000_000)
        legacy.ix_new.assert_called_once_with(*CONFIG)
        legacy.ix_free.assert_called_once()


@unittest.skipUnless(LIB, "set IPVX_RELAY to a trusted local build")
class HardDeadline(unittest.TestCase):
    def test_creation(self):
        lib = load(LIB)
        for hard in (0, 190_000_001, 2**64-1):
            self.assertIsNone(lib.ix_new_bounded(*CONFIG, hard))
        for hard in (False, True, 1.0, "1", -1, 0, 190_000_001, 2**64+1):
            with self.subTest(hard=hard), self.assertRaisesRegex(ValueError, "hard deadline"):
                Relay(LIB, *CONFIG, hard_until=hard)
        with self.assertRaises(TypeError):
            Relay(LIB, *CONFIG, 1)
        for hard in (1, 190_000_000):
            with Relay(LIB, *CONFIG, hard_until=hard) as relay:
                relay.grant(hard-1, hard)
                self.assertTrue(relay.current(hard-1))
                self.assertFalse(relay.current(hard))

    def test_no_clipping_or_revival(self):
        for initial in (False, True):
            with self.subTest(initial=initial), Relay(LIB, *CONFIG, hard_until=4_000_000) as relay:
                if initial:
                    relay.grant(0, 3_000_000)
                with self.assertRaises(ValueError):
                    relay.grant(2_500_000, 4_000_001)
                self.assertFalse(relay.current(2_500_000))
                with self.assertRaises(ValueError):
                    relay.grant(2_500_000, 4_000_000)

    def test_repeated_extensions(self):
        with Relay(LIB, *CONFIG, hard_until=9_000_000) as relay:
            relay.grant(0, 4_000_000)
            relay.grant(2_500_000, 6_700_000)
            relay.grant(6_699_999, 9_000_000)
            self.assertTrue(relay.current(8_999_999))
            self.assertFalse(relay.current(9_000_000))
            with self.assertRaises(ValueError):
                relay.grant(8_999_999, 9_000_001)
        for at, until in ((9, 2000), (10, 1000), (1000, 2000), (100, 4_500_101)):
            with self.subTest(at=at), Relay(LIB, *CONFIG, hard_until=9_000_000) as relay:
                relay.grant(10, 1000)
                with self.assertRaises(ValueError):
                    relay.grant(at, until)

    def test_data_and_ack_at_ingress_and_release(self):
        hard = 6_700_000
        for side, index in ((0, 4), (1, 3)):
            history = History(Corpus("bounded"), lane=1, index=index, total=43_520)
            history.batch(start=40_960)
            args = (1, index, history.total, history.nodes, history.context, b"".join(history.keys))
            first, second, ack = (b64decode(op[3]) for op in history.ops)
            for when in (hard-1, hard, hard+1):
                for held in (False, True):
                    with self.subTest(side=side, when=when, held=held), \
                            Relay(LIB, *args, hard_until=hard) as relay:
                        relay.grant(0, 4_000_000)
                        relay.frame(0, 2_000_000, first)
                        relay.grant(2_500_000, hard)
                        if side:
                            relay.frame(0, 2_500_001, second)
                        frame = ack if side else second
                        if not held and when >= hard:
                            # The binding also checks the untouched output buffer.
                            with self.assertRaisesRegex(ValueError, "frame rejected"):
                                relay.frame(side, when, frame)
                            self.assertFalse(relay.current(hard-1))
                            continue
                        candidate = relay.frame(side, hard-2 if held else when, frame)
                        self.assertEqual(sha256(candidate).hexdigest(), history.results[1+side])
                        self.assertEqual(relay.current(when), when < hard)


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
