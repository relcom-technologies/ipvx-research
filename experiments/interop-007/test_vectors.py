"""Cross-check the synthetic expectations by parsing the actual bytes and call order."""
from base64 import b64decode, b64encode
from collections import Counter
from hashlib import sha256
import hmac
import json
from pathlib import Path
import unittest

from generate import generate


HERE = Path(__file__).resolve().parent


def number(raw):
    return int.from_bytes(raw, "big")


def accept_config(row):
    nodes = row["nodes"]
    keys = bytes.fromhex(row["keys"])
    parts = {keys[j:j+32] for j in range(0, 128, 32)}
    return (0 < row["total"] <= 1_000_000_000 and row["lane"] in (0, 1)
            and 1 <= row["index"] <= 6 and len(set(nodes)) == 8
            and min(nodes) > 0 and max(nodes) <= 42 and {nodes[0], nodes[-1]} == {1, 2}
            and len(parts) == 4 and bytes(32) not in parts and any(bytes.fromhex(row["context"])))


class Transcript:
    def __init__(self, row):
        self.row = row
        self.closed = False
        self.last = self.deadline = 0
        self.seq = [1, 1]
        self.pending_ack = False
        self.next_offset = 0 if row["lane"] == 0 else None

    def apply(self, op):
        verb, now, *args = op
        live = not self.closed and self.last <= now < self.deadline
        if verb == "current":
            return int(live)
        if verb == "grant":
            until, = args
            if ((live or self.deadline == 0 and not self.closed)
                    and self.deadline < until <= 190_000_000 and 0 < until-now <= 4_500_000):
                self.last, self.deadline = now, until
                return 1
        elif verb == "frame" and live:
            result = self.forward(*args)
            if result:
                self.last = now
                return result
        self.closed = True
        return 0

    def forward(self, side, encoded, cap):
        """Reconstruct the only admissible record from the frontiers of this history."""
        raw = b64decode(encoded, validate=True)
        if side != int(self.pending_ack) or not 138 <= len(raw) <= cap:
            return 0
        i = self.row["index"]
        nodes = self.row["nodes"]
        if side == 1:
            i, nodes = 7-i, nodes[::-1]
        if raw[:14] != bytes([2, 0, 0, 0, 0, nodes[i], 2, 0, 0, 0, 0, nodes[i-1], 136, 182]):
            return 0
        if raw[14:20] != b"IXB2" + bytes([side+1, i-1]) or raw[22:54].hex() != self.row["context"]:
            return 0
        keys = bytes.fromhex(self.row["keys"])[side * 64:side * 64 + 64]
        if (hmac.new(keys[:32], raw[:-32], sha256).digest() != raw[-32:]
                or number(raw[70:78]) != self.seq[side]):
            return 0
        total = self.row["total"]
        # The first alternate DATA chooses the batch boundary for this lane.
        position = self.next_offset if self.next_offset is not None else number(raw[54:62])
        if position >= total:
            return 0
        start = position // 10240 * 10240
        end = min(start + 10240, total)
        count = (end - start + 1279) // 1280
        if number(raw[54:62]) != start or number(raw[20:22]) != count:
            return 0
        if side:
            payload = 32 if end == total else 0
            offset = end
        else:
            payload = min(1280, total-position)
            offset = position
            if position % 1280 or self.next_offset is None and position != start:
                return 0
        if number(raw[62:70]) != offset or len(raw) != payload + 138:
            return 0
        self.seq[side] += 1
        self.pending_ack = not side and position+payload == end
        self.next_offset = start if self.pending_ack else end if side else position+payload
        forwarded = bytearray(raw[:-32])
        forwarded[5], forwarded[11], forwarded[19] = nodes[i+1], nodes[i], i
        return sha256(forwarded + hmac.new(keys[32:], forwarded, sha256).digest()).hexdigest()


class Vectors(unittest.TestCase):
    def test_published_vectors(self):
        raw, oracle = generate()
        self.assertEqual(raw, (HERE/"cases.json").read_bytes())
        self.assertEqual(oracle, (HERE/"oracle.json").read_bytes())
        self.assertEqual(sha256(raw).hexdigest(),
                         "97ad82c1b33758328903dc1ab7d0c99a1f5287d8226f571157c4803aa3cb3d02")
        self.assertEqual(sha256(oracle).hexdigest(),
                         "2a89f2bbed4c66c9a61b3a9e9ff664394ad71b3bcf1397d46afa71f0fc8ede1e")
        self.assertLess(len(raw), 1_500_000)
        self.check(raw, oracle)

    def test_fresh_trace(self):
        raw, oracle = generate("different-issuer-fixture")
        self.assertEqual((raw, oracle), generate("different-issuer-fixture"))
        self.assertNotEqual(raw, (HERE/"cases.json").read_bytes())
        self.assertNotEqual(oracle, (HERE/"oracle.json").read_bytes())
        self.check(raw, oracle)

    def check(self, raw, oracle):
        cases, out = json.loads(raw), json.loads(oracle)
        self.assertEqual(set(cases), {"schema", "cases"})
        self.assertEqual(cases["schema"], "INTEROP-007/cases/1")
        self.assertEqual(set(out), {"schema", "cases_sha256", "answers"})
        self.assertEqual(out["schema"], "INTEROP-007/answers/1")
        self.assertEqual(out["cases_sha256"], sha256(raw).hexdigest())
        self.assertEqual(len(cases["cases"]), 198)
        counts, flows = Counter(), set()
        for idx, (row, answer) in enumerate(zip(cases["cases"], out["answers"], strict=True), 1):
            with self.subTest(case=idx):
                self.assertEqual(set(row), {"id", "lane", "index", "total", "nodes", "context",
                                            "keys", "ops"})
                self.assertEqual(row["id"], idx)
                self.assertEqual(len(bytes.fromhex(row["keys"])), 128)
                self.assertEqual(len(bytes.fromhex(row["context"])), 32)
                self.assertEqual(len(row["nodes"]), 8)
                for n in [row["total"], row["lane"], row["index"], *row["nodes"]]:
                    self.assertTrue(type(n) is int and 0 <= n < 2**53)
                created = int(accept_config(row))
                counts["created", created] += 1
                if not created:
                    self.assertEqual(row["ops"], [])
                expected = []
                state = Transcript(row)
                for op in row["ops"]:
                    arity = {"grant": 3, "current": 2, "frame": 5}[op[0]]
                    self.assertEqual(len(op), arity)
                    for n in (op[1:3] + op[4:] if arity == 5 else op[1:]):
                        self.assertTrue(type(n) is int and 0 <= n < 2**53)
                    if arity == 5:
                        wire = b64decode(op[3], validate=True)
                        self.assertEqual(b64encode(wire).decode("ascii"), op[3])
                        self.assertLessEqual(len(wire), 1419)
                        self.assertLessEqual(op[4], 1514)
                    result = state.apply(op)
                    expected.append(result)
                    counts[op[0], int(bool(result))] += 1
                    if result and op[0] == "frame":
                        flows.add((row["lane"], row["index"], row["nodes"][0], op[2]))
                self.assertEqual(answer, dict(id=idx, created=created, results=expected))
        self.assertEqual(counts, {("created", 1): 171, ("created", 0): 27,
                                  ("grant", 1): 191, ("grant", 0): 138,
                                  ("current", 1): 29, ("current", 0): 258,
                                  ("frame", 1): 249, ("frame", 0): 113})
        self.assertEqual(len(flows), 2 * 6 * 2 * 2)
