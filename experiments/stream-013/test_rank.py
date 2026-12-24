"""Portable STREAM-013 ranking tests, independent of BCP and its state."""
from collections import namedtuple
import struct
import subprocess
import sys
import unittest

import rank


Path = namedtuple("Path", "cost hops nodes edges session")
ZERO = bytes(32)
HIGH = b"\xff" * 32


def route(*interior, cost=0, rule=ZERO, version=0, session=ZERO):
    nodes = (1, *interior, 2)
    hops = len(nodes) - 1
    return Path(cost, hops, nodes, ((rule, version),) * hops, session)


def direct(mask=3, cost=0, hops=1, source=1, dest=2):
    # Independent wire fixture, also used to put invalid values on the wire.
    return (struct.pack(">BQB", mask, cost, hops) + source.to_bytes(32, "big")
            + dest.to_bytes(32, "big") + HIGH + struct.pack(">Q", 2**64 - 1) + ZERO)


class PortableRanking(unittest.TestCase):
    def pair(self, offers, i, j):
        self.assertEqual(rank.select(rank.encode(offers)), struct.pack(">BHH", 1, i, j))

    def test_skip_primary_without_backup(self):
        blocked = route(3, 4)
        left = route(4, cost=2)
        right = route(3, cost=3)
        self.pair([(3, blocked), (3, right), (3, left)], 2, 1)
        self.pair([(3, left), (3, blocked), (3, right)], 0, 2)

    def test_primary_priority_over_pair_cost(self):
        # Each cheap alternative intersects the first primary. Together they cost less.
        offers = [(3, route(3, cost=1)), (3, route(4, cost=1)),
                  (3, route(5, cost=10)), (3, route(3, 4))]
        self.pair(offers, 3, 2)

    def test_receipt_mask_applies_to_backup_only(self):
        one, two, three = route(3), route(4), route(5)
        self.pair([(3, one), (1, two)], 1, 0)
        self.pair([(1, one), (1, two), (3, three)], 0, 2)
        self.assertEqual(rank.select(rank.encode([(1, one), (1, two)])), b"\x00")

    def test_direct_paths_cannot_back_each_other(self):
        direct_a = route(rule=HIGH)
        direct_b = route(session=HIGH)
        both = [(3, direct_a), (3, direct_b)]
        for offers in ([], both[:1], both, [(3, route(3)), (3, route(4, 3))]):
            self.assertEqual(rank.select(rank.encode(offers)), b"\x00")
        self.pair(both + [(3, route(3))], 1, 2)

    def test_rank_fields_and_original_indices(self):
        # The two candidates overlap. The remaining offer is the only partner.
        late_rule = route(3, 4)._replace(edges=((ZERO, 0), (HIGH, 0), (ZERO, 0)))
        low, high = 2**255 - 1, 2**256 - 1
        for first, later in (
            (route(3, 4), route(3, cost=1)),
            (route(3, 5), route(3, 4, 5)),
            (route(3, low, rule=HIGH), route(3, high)),
            (route(3, 4, session=HIGH), late_rule),
            (route(3, version=255, session=HIGH), route(3, version=256)),
            (route(3, session=ZERO), route(3, session=HIGH)),
        ):
            with self.subTest(first=first.nodes, later=later.nodes):
                partner = route(6, cost=3)
                self.pair([(3, later), (3, partner), (1, first)], 2, 1)
                self.pair([(3, later), (1, route(6)), (3, first)], 1, 2)

    def test_count_hop_and_cost_limits(self):
        maximum = 7 * (2**32 - 1)
        offers = [(3, route(*range(i, i + 6), cost=maximum)) for i in range(1533, 2, -6)]
        self.assertEqual(len(offers), 256)
        self.assertEqual(len(rank.encode(offers)), 147970)
        self.pair(offers, 255, 254)
        with self.assertRaises(ValueError):
            rank.encode(offers + [(1, route())])

    def test_exact_document(self):
        raw = b"\x00\x01" + direct(cost=2**32 - 1)
        path = route(cost=2**32 - 1, rule=HIGH, version=2**64 - 1)
        self.assertEqual(rank.encode([(3, path)]), raw)
        self.assertEqual(rank.select(raw), b"\x00")
        for end in range(len(raw)):
            with self.assertRaises(ValueError):
                rank.select(raw[:end])
        for bad in (b"\x00\x00\x00", b"\x01\x01", raw + b"\x00", raw + raw):
            with self.assertRaises(ValueError):
                rank.select(bad)

    def test_invalid_fields_and_duplicate_identity(self):
        for bad in (direct(mask=0), direct(mask=2), direct(mask=7), direct(cost=2**32),
                    direct(hops=0), direct(hops=8), direct(source=0), direct(dest=1)):
            with self.assertRaises(ValueError):
                rank.select(b"\x00\x01" + bad)
        # Even a complete pair followed by a bad record must fail.
        valid = rank.encode([(3, route(3)), (3, route(rule=HIGH, version=2**64 - 1))])
        for bad in (direct(source=4), direct(dest=4), direct(), direct(cost=2), direct(mask=1)):
            with self.assertRaises(ValueError):
                rank.select(b"\x00\x03" + valid[2:] + bad)

    def test_encoder_rejects_bad_local_fields(self):
        for bad in (route(3, 3), route(0), route(2**256), route(cost=-1), route(cost=True),
                    route(rule=b""), route(session=ZERO + b"\x00"), route(version=2**64),
                    route()._replace(hops=2), route()._replace(edges=())):
            with self.assertRaises(ValueError):
                rank.encode([(3, bad)])

    def test_cli_distinguishes_no_pair_and_invalid_input(self):
        good = rank.encode([(3, route(4)), (1, route(3))])
        for raw, status, expected in (
            (good, 0, bytes.fromhex("0100010000")),
            (b"\x00\x00", 0, b"\x00"),
            (good + b"\x00", 1, b""),
            (bytes(147971), 1, b""),
            (b"", 1, b""),
        ):
            result = subprocess.run([sys.executable, "-I", "-B", rank.__file__], input=raw,
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (status, expected, b""))


if __name__ == "__main__":
    unittest.main()
