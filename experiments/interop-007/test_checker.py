"""Acceptance, comparison and strict decoding for the standalone reviewer."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from check_transit import HERE, LIMIT, check, load


def review(path):
    return subprocess.run([sys.executable, "-I", "-S", "-B", str(HERE/"check_transit.py"), str(path)],
                          capture_output=True, timeout=15)


class Checker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = load(HERE/"oracle.json")
        cls.rows = cls.out["answers"]
        cls.creation = next(i for i, row in enumerate(cls.rows) if not row["created"])
        cls.frame, cls.step = next((i, j) for i, row in enumerate(cls.rows)
                                   for j, v in enumerate(row["results"]) if isinstance(v, str))
        cls.bit = next(i for i, row in enumerate(cls.rows) if row["results"])

    def test_exact(self):
        result = review(HERE/"oracle.json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), dict(total=198, matched=198, failed=[],
                         first_difference={}, independent_implementation_established=False,
                         release_approved=False))

    def test_first_difference(self):
        obj = deepcopy(self.out)
        rows = obj["answers"]
        rows[self.creation]["created"] = 1
        rows[self.bit]["results"][0] ^= 1
        rows[self.bit]["results"][1] ^= 1
        rows[self.frame]["results"][self.step] = "00"*32
        first = {str(self.creation+1): 0, str(self.bit+1): 1, str(self.frame+1): self.step+1}
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/"answer.json"
            p.write_text(json.dumps(obj), encoding="utf-8")
            result = review(p)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), dict(total=198, matched=195,
                         failed=sorted(map(int, first)), first_difference=first,
                         independent_implementation_established=False, release_approved=False))
        rows[self.frame]["created"] = 0
        self.assertEqual(check(obj)["first_difference"][str(self.frame+1)], 0)

    def test_shape_and_types(self):
        for change in (
                lambda obj: obj.update(cases_sha256="ff"*32), lambda obj: obj.update(schema=None),
                lambda obj: obj.update(extra=1), lambda obj: obj["answers"].pop(),
                lambda obj: obj["answers"].reverse(), lambda obj: obj["answers"][0].update(id=True),
                lambda obj: obj["answers"][0].update(created=True),
                lambda obj: obj["answers"][0].update(results={}),
                lambda obj: obj["answers"][0].update(junk=0),
                lambda obj: obj["answers"][-1]["results"].pop()):
            obj = deepcopy(self.out)
            change(obj)
            with self.assertRaises(ValueError):
                check(obj)
        for i, j, invalid in ((self.frame, self.step, [1, False, 0.0, None, "AB"*32, "0"*63, "0"*64+"\n"]),
                              (self.bit, 0, ["00"*32, False, 0.0, -1, 2, None])):
            for value in invalid:
                obj = deepcopy(self.out)
                obj["answers"][i]["created"] ^= 1  # An earlier discrepancy cannot hide invalid data.
                obj["answers"][i]["results"][j] = value
                with self.assertRaises(ValueError):
                    check(obj)

    def test_decode_and_pins(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/"answer.json"
            for bad in (b"", b"\xff", b'{"a":{"x":1,"x":1}}', b"1e10", b"NaN",
                        b"Infinity", b"-Infinity", b"0"*(LIMIT+1)):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    load(p)
            p.write_bytes(b"{}")
            result = review(p)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            with patch("check_transit.HERE", Path(folder)):
                for name in ("cases.json", "oracle.json"):
                    ref = (HERE/name).read_bytes()
                    (Path(folder)/name).write_bytes(ref+b" ")
                    with self.assertRaises(ValueError):
                        check(self.out)
                    (Path(folder)/name).write_bytes(ref)
                self.assertEqual(check(self.out)["matched"], 198)
