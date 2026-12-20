"""Independent object, cost and transcript checks for STREAM-019."""
from hashlib import sha256, shake_256
from io import BytesIO
import json
import unittest

from check19 import check, expected


def _series(large=False):
    size = 1_000_000_000 if large else 706_561
    faults = ("control", "loss") if large else ("control", "loss", "revoked", "unavailable", "ack")
    return [expected(src, width, wait, size, fault)
            for src in (1, 2) for width in (1, 16, 32)
            for wait in (1000, 25000) for fault in faults]


def _line(row):
    return json.dumps(row, sort_keys=True).encode() + b"\n"


class Arithmetic(unittest.TestCase):
    def test_short_object(self):
        digest = sha256()
        for offset in range(0, 706561, 10240):
            batch = shake_256(bytes(range(16)) + offset.to_bytes(4, "big"))
            digest.update(batch.digest(min(706561 - offset, 10240)))
        # 552 full DATA at 46 us, one short DATA at 5 us, 69 ACKs
        # at 5 us and one final ACK at 6 us, plus five waits.
        self.assertEqual(expected(2, 16, 25000, 706561, "control"), dict(
            source=2, width=16, wait_us=25000, bytes=706561, fault="control", result="complete",
            scheduled_us=150748, groups=5, peak=163840, sent=553, delivered=553, replies=70,
            accepted=70, stored=706561, confirmed=706561, duplicate=0, switches=0, cut=0,
            discarded=0, refusal=0, renewals=0, digest=digest.hexdigest()))

    def test_stop_with_unconfirmed_prefix(self):
        for fault, code in (("revoked", 5), ("unavailable", 4)):
            self.assertEqual(expected(1, 32, 25000, 706561, fault), dict(
                source=1, width=32, wait_us=25000, bytes=706561, fault=fault, result=fault,
                scheduled_us=73872, groups=2, peak=327680, sent=512, delivered=263, replies=32,
                accepted=32, stored=336640, confirmed=327680, duplicate=0, switches=0,
                cut=327680, discarded=249, refusal=code, renewals=0, digest=""))

    def test_retry_size_depends_on_failure(self):
        for fault, values in (
            ("loss", (1181716, 681, 560, 70, 8960, 327680, 121)),
            ("ack", (1175759, 554, 554, 71, 1, 706560, 0)),
        ):
            row = expected(1, 16, 25000, 706561, fault)
            self.assertEqual(tuple(row[field] for field in (
                "scheduled_us", "sent", "delivered", "replies", "duplicate", "cut", "discarded"
            )), values)
            self.assertEqual((row["groups"], row["accepted"], row["switches"]), (6, 70, 1))

    def test_billion_byte_control(self):
        # Serialization is independent of the number of waits. The final
        # batch has two full DATA chunks and a 32-byte digest ACK.
        wire = 781250 * 46 + 97656 * 5 + 6
        for width, groups in ((1, 97657), (16, 6104), (32, 3052)):
            row = expected(2, width, 1000, 10**9, "control")
            self.assertEqual(row["scheduled_us"], wire + 1000*groups)
            self.assertEqual(row["groups"], groups)
            self.assertEqual(row["confirmed"], 10**9)
            self.assertEqual(row["digest"],
                             "1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f")

    def test_guard_before_and_after_the_middle(self):
        for fault in ("control", "loss"):
            early = expected(1, 1, 25000, 10**9, fault)
            self.assertEqual(early["result"], "guard")
            self.assertEqual(early["groups"], 7015)
            self.assertEqual(early["scheduled_us"], 177991595)
            self.assertEqual(early["confirmed"], 71833600)
            self.assertEqual((early["switches"], early["cut"], early["discarded"]), (0, 0, 0))
            self.assertEqual(early["digest"], "")
        late = expected(2, 16, 25000, 10**9, "loss")
        self.assertEqual((late["result"], late["digest"]), ("guard", ""))
        self.assertEqual((late["confirmed"], late["groups"]), (936181760, 5715))
        self.assertEqual((late["scheduled_us"], late["renewals"]), (177982120, 59))
        self.assertEqual((late["duplicate"], late["switches"]), (8960, 1))
        final = expected(2, 32, 25000, 10**9, "loss")
        self.assertEqual((final["result"], final["scheduled_us"]), ("complete", 113762722))
        self.assertEqual((final["groups"], final["accepted"]), (3053, 97657))


class Records(unittest.TestCase):
    def test_full_series(self):
        for large, name, counts in (
            (False, "short", dict(complete=36, revoked=12, unavailable=12)),
            (True, "large", dict(complete=16, guard=8)),
        ):
            data = b"".join(map(_line, _series(large)))
            self.assertEqual(check(name, BytesIO(data)),
                             dict(series=name, checked=sum(counts.values()), outcomes=counts))

    def test_explicit_large_directions(self):
        rows = list(map(_line, _series(True)))
        for name, group, other in (("large-1", rows[:12], rows[12:]),
                                   ("large-2", rows[12:], rows[:12])):
            self.assertEqual(check(name, BytesIO(b"".join(group))),
                             dict(series=name, checked=12, outcomes=dict(complete=8, guard=4)))
            for label, bad in (
                ("omitted", group[:6] + group[7:]),
                ("truncated", group[:-1]),
                ("duplicate", group[:6] + group[5:6] + group[7:]),
                ("extra", group + group[-1:]),
                ("swapped", other),
                ("mixed", group[:-1] + other[-1:]),
                ("both", rows),
            ):
                with self.subTest(series=name, error=label), self.assertRaises(ValueError):
                    check(name, BytesIO(b"".join(bad)))

    def test_large_requires_both_directions_in_order(self):
        rows = list(map(_line, _series(True)))
        first, second = rows[:12], rows[12:]
        for bad in (first, second, first + first, second + first, first + second[:-1]):
            with self.assertRaises(ValueError):
                check("large", BytesIO(b"".join(bad)))

    def test_strict_order_and_framing(self):
        rows = list(map(_line, _series()))
        valid = b"".join(rows)
        for data in (b"", valid[:-1], b"".join(rows[:-1]), valid + rows[-1], valid + b"\n",
                     valid + b"x", valid + b" ", rows[0] + valid, rows[1] + rows[0] + b"".join(rows[2:]),
                     b"\xff" + valid, b'{"source":1,' + valid[1:], b" " * 4096 + valid,
                     b"[" * 1500 + b"]" * 1500 + b"\n"):
            with self.assertRaises(ValueError):
                check("short", BytesIO(data))

    def test_exact_members_types_and_values(self):
        rows = _series()
        row, rest = rows[0], b"".join(map(_line, rows[1:]))
        for key, value in row.items():
            changed = value + 1 if type(value) is int else value + "x"
            with self.subTest(field=key), self.assertRaises(ValueError):
                check("short", BytesIO(_line({**row, key: changed}) + rest))
        for obj in ([], None, dict(row, extra=0), dict(row, source=True), dict(row, cut=False),
                    dict(row, width=1.0), dict(row, replies="70"), dict(row, sent=float("nan")),
                    {k: v for k, v in row.items() if k != "digest"}):
            with self.assertRaises(ValueError):
                check("short", BytesIO(_line(obj) + rest))


if __name__ == "__main__":
    unittest.main()
