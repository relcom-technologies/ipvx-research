"""Reproduce the two in-memory exchanges and the public byte example."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from exchange import OfflineControl, exchange
from exercise import CASES, HERE, build, compare, packed, run_case


class Exchange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.go = build(Path(temp.name))

    def test_public_example(self):
        row = json.loads((HERE/"example.json").read_bytes())
        source = int(row["source"], 16)
        opens, contexts, receipts = (tuple(map(bytes.fromhex, row[k]))
                                     for k in ("opens", "contexts", "receipts"))
        raw = packed(source, opens, contexts, receipts)
        self.assertEqual(len(raw), 660)
        self.assertEqual(sha256(raw).hexdigest(), row["transcript_sha256"])
        manifest = compare(self.go, source, opens, contexts, receipts, True)
        self.assertEqual(opens[0][4:60].hex(), row["manifest"])
        self.assertEqual((source, manifest.total, manifest.digest.hex()), CASES[0])

    def test_two_fresh_setups(self):
        with patch("socket.socket", side_effect=AssertionError("unexpected socket")):
            lines = [json.dumps(run_case(self.go, *args), sort_keys=True) for args in CASES]
        self.assertEqual(("\n".join(lines)+"\n").encode(), (HERE/"results.jsonl").read_bytes())

    def test_no_completion_for_repeated_lane_key(self):
        # The second OPEN passes BCP packet validation. The application must
        # reject it before constructing or sending a phase-two receipt.
        calls = []
        deliver = OfflineControl.deliver

        def observe(control, route, kind, message, request, plain):
            result = deliver(control, route, kind, message, request, plain)
            calls.append((kind, len(result[0])))
            return result

        keys = tuple(bytes([n])*32 for n in (1, 2, 1, 4))
        with patch.object(OfflineControl, "deliver", observe), \
                self.assertRaisesRegex(ValueError, "repeated IXO3 content key"):
            exchange(1, 1, sha256(b"x").digest(), bytes(range(16)), keys)
        self.assertEqual(calls, [(5, 128), (6, 138), (5, 128)])
