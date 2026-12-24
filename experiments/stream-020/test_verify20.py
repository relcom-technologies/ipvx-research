"""Check the lab's independent socket taps, mode selection and grant boundaries."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify20 as v
from layout import assigned


class Audit(unittest.TestCase):
    def test_bulk_buffers(self):
        rows = {n: {"ports": []} for n in v.NODES}
        sockets = {}
        for a, b in assigned(1):
            rows[a]["ports"].append(dict(peer=b, rx=b))
            sockets[f"r{a}p{b}"] = [4194304, b, 0]
        self.assertEqual(v.socket_stats(rows, sockets), [4194304])
        name = next(iter(sockets))
        _, count, _ = sockets[name]
        for entry in ([0, count, 0], [1, count, False], [1, count+1, 0], [1, count, 1]):
            with self.assertRaises(ValueError):
                v.socket_stats(rows, {**sockets, name: entry})
        sockets.pop(name)
        with self.assertRaises(ValueError):
            v.socket_stats(rows, sockets)

    def test_case_is_external(self):
        for args in ((True, v.SHORT, "control"), (1, 40961, "control"), (2, v.LARGE, "final")):
            with self.assertRaisesRegex(ValueError, "case"):
                v.audit(None, *args)

    def test_control_requires_both_routes(self):
        grants = [dict(index=i, start_us=10*i, end_us=10*i+1) for i in (0, 1)]
        rows = {n: dict(start_us=12, end_us=100, samples=[]) for n in (1, 2)}
        lanes = [dict(context=bytes([i])*32, nodes=[1, 2]) for i in (0, 1)]
        args = rows, lanes, dict(renewals=grants), dict(total=v.SHORT)
        self.assertEqual(v.permissions(*args), [1, 1])
        rows[1]["start_us"] = 9
        with self.assertRaises(ValueError):
            v.permissions(*args)
        rows[1].update(start_us=12, end_us=4500000)
        with self.assertRaises(ValueError):
            v.permissions(*args)
