"""Check deterministic IXN4 inputs and reader results against the signed histories."""
from hashlib import sha256
from itertools import product
import json
import unittest

from cases14 import ROOT, cases
from notice14 import pack_notice, parse_notice


class NoticeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.batch = cases()

    def test_inventory(self):
        self.assertEqual(self.batch, cases())
        digests = [sha256(raw).digest() for raw, _ in self.batch]
        self.assertEqual(digests, sorted(set(digests)))
        self.assertEqual(len(digests), 56)
        self.assertEqual(sum(answer is None for _, answer in self.batch), 28)
        self.assertTrue(any(len(raw) > 756 for raw, _ in self.batch))

    def test_public_projections(self):
        evidence = {}
        for src in (1, 2):
            doc = json.loads((ROOT/"evidence"/f"chain-{src}.json").read_bytes())
            evidence[bytes.fromhex(doc["local"])] = doc["updates"]
        seen = set()
        for raw, answer in self.batch:
            if answer is None:
                continue
            self.assertEqual((len(raw), len(answer)), (692, 33))
            local, relay, height = raw[:312], raw[312], answer[0]
            ixu2 = bytes.fromhex(evidence[local][height-1][relay-3])
            self.assertEqual(pack_notice(relay, ixu2), raw[313:])
            seen.add((local, relay, height))
        self.assertEqual(seen, set(product(evidence, (3, 4), range(2, 9))))

    def test_python_reader(self):
        for i, (raw, expected) in enumerate(self.batch, 1):
            with self.subTest(case=i):
                args = raw[:312], raw[312], raw[313:]
                if expected is None:
                    with self.assertRaises(ValueError):
                        parse_notice(*args)
                else:
                    head = parse_notice(*args)
                    self.assertEqual(bytes([head.height])+head.identity, expected)


if __name__ == "__main__":
    unittest.main()
