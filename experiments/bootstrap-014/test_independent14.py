"""Use the two signed BOOTSTRAP-014 histories as the offline audit baseline."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from chain14 import chain
from independent14 import check_cache

PUBLIC = Path(__file__).resolve().parent/"evidence"


def compact(frames, relay):
    prior, new = frames[2, relay], frames[3, relay]
    ref = sha256(b"IPvX/BOOTSTRAP-014/support\0"+prior[-556:]).digest()
    return new[:14]+b"IXD4"+new[19:20]+ref+new[22:-556]


def changed(raw, offset):
    value = bytearray(raw)
    value[offset] ^= 1
    return bytes(value)


class CacheAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = set()
        cls.chains = [chain(json.loads((PUBLIC/f"chain-{src}.json").read_bytes()), src, keys)[1]
                      for src in (1, 2)]

    def test_exact_bytes_on_hit_and_miss(self):
        for frames in self.chains:
            for relay in (3, 4):
                delta = compact(frames, relay)
                self.assertEqual(len(delta), 412)
                self.assertIsNone(check_cache(frames, relay, delta, frames[3, relay].hex(), True))
                self.assertIsNone(check_cache(frames, relay, delta, None, False))

    def test_all_delta_octets_bound_even_on_miss(self):
        frames = self.chains[0]
        delta = compact(frames, 3)
        for i in range(len(delta)):
            with self.subTest(offset=i), self.assertRaises(ValueError):
                check_cache(frames, 3, changed(delta, i), None, False)

    def test_restoration_is_canonical_and_conditional(self):
        frames = self.chains[1]
        delta, full = compact(frames, 4), frames[3, 4].hex()
        for recorded in (None, full.upper(), full+"00", full[:-2], bytes.fromhex(full),
                         frames[2, 4].hex(), frames[3, 3].hex()):
            with self.assertRaises(ValueError):
                check_cache(frames, 4, delta, recorded, True)
        for recorded in (full, "", False):
            with self.assertRaises(ValueError):
                check_cache(frames, 4, delta, recorded, False)

    def test_predecessor_and_support_are_separate_checks(self):
        original = self.chains[0]
        for height, offset, why in ((2, 106, "transition"), (3, 74, "transition"),
                                    (2, 383, "support"), (2, -1, "support")):
            frames = original.copy()
            frames[height, 3] = changed(frames[height, 3], offset)
            delta = compact(original if offset in (383, -1) else frames, 3)
            with self.assertRaisesRegex(ValueError, why):
                check_cache(frames, 3, delta, None, False)

    def test_invalid_inputs_raise_value_error(self):
        frames = self.chains[0]
        delta = compact(frames, 3)
        for bad in (None, {}, [], {(2, 3): frames[2, 3]}, {(3, 3): frames[3, 3]}):
            with self.assertRaises(ValueError):
                check_cache(bad, 3, delta, None, False)
        for raw in (None, bytearray(delta), delta[:-1], delta+b"0",
                    compact(self.chains[1], 3), compact(frames, 4)):
            with self.assertRaises(ValueError):
                check_cache(frames, 3, raw, None, False)
        for relay, flag in ((True, False), (3.0, False), (2, False), (3, 0), (3, None)):
            with self.assertRaises(ValueError):
                check_cache(frames, relay, delta, None, flag)


if __name__ == "__main__":
    unittest.main()
