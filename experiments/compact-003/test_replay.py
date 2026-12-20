"""Replay a fully enabled path and reject corrupted or contradictory traces."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from replay_ready import trial

CASE = (1, 3, 7, 0)


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = Path(__file__).with_name("sample.json").read_bytes()
        cls.row = json.loads(cls.raw)

    def test_all_four_directions(self):
        self.assertEqual(sha256(self.raw).hexdigest(),
                         "edcc293f74b9660c298b30ee52cb55c5b5abee66063b108abd7572bb9d621dd3")
        self.assertEqual(trial(self.row, CASE), (4, 4, 12, 10578, 17778))

    def test_contradictory_masks_and_replay(self):
        for loss in (1,2,4,8):
            with self.assertRaisesRegex(ValueError, "omitted compact"):
                trial(dict(self.row, loss=loss), (1,3,7,loss))
        for mode in (3,5,6):
            with self.assertRaisesRegex(ValueError, "unexpected READY"):
                trial(dict(self.row, mode=mode), (1,3,mode,0))
        duplicate = deepcopy(self.row)
        duplicate["frames"][8] = duplicate["frames"][4]
        with self.assertRaisesRegex(ValueError, "sequence"):
            trial(duplicate, CASE)

    def test_byte_changes(self):
        for field in ("frames", "ready", "keys"):
            for i, original in enumerate(self.row[field]):
                for index in (0,-1):
                    sample = deepcopy(self.row)
                    bad = bytearray.fromhex(original)
                    bad[index] ^= 1
                    sample[field][i] = bad.hex()
                    with self.subTest(field=field, i=i, index=index):
                        with self.assertRaises((InvalidSignature, ValueError)):
                            trial(sample, CASE)
