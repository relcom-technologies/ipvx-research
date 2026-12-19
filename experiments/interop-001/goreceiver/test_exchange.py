"""Cross-check the stored public Go/Python exchange without opening sockets."""
from hashlib import sha256
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from exchange import replay
from bcp.wire import Reject

CAPTURE = Path(__file__).with_name("exchange.json")


class Mixed(unittest.TestCase):
    def test_recorded_matrix(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            self.assertEqual(replay(CAPTURE), dict(transactions=12, packets=24, frames=48))
        raw = CAPTURE.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "99a8253ff3d7b432e1bc1c39bee441808953f314e47d7e26f223598f04eba358")
        self.assertEqual(sum(len(bytes.fromhex(f)) for row in json.loads(raw) for f in row["frames"]), 55064)

    def test_reject_change_to_each_hop(self):
        for i in range(4):
            rows = json.loads(CAPTURE.read_bytes())
            raw = bytearray.fromhex(rows[0]["frames"][i])
            raw[-1] ^= 1
            rows[0]["frames"][i] = raw.hex()
            self.refuse(rows)

    def test_reject_spliced_valid_receipt_and_reused_transaction(self):
        rows = json.loads(CAPTURE.read_bytes())
        rows[0]["frames"][2:] = rows[3]["frames"][2:]
        self.refuse(rows)
        rows = json.loads(CAPTURE.read_bytes())
        rows[3].update(frames=rows[0]["frames"], sha256=rows[0]["sha256"])
        self.refuse(rows)

    def test_reject_false_digest_size_and_missing_trial(self):
        for field, value in (("sha256", "00"*32), ("bytes", 128)):
            rows = json.loads(CAPTURE.read_bytes())
            rows[0][field] = value
            self.refuse(rows)
        self.refuse(json.loads(CAPTURE.read_bytes())[:-1])

    def refuse(self, rows):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"changed.json"
            path.write_text(json.dumps(rows))
            with self.assertRaises((ValueError, Reject)):
                replay(path)
