"""Synthetic plaintext and receipt checks. No transport or real keys."""
from hashlib import sha256
import unittest

import opening


SOURCE = 2**256 - 1
STREAM = bytes(range(16))
TOTAL = 0x01020304
DIGEST = bytes(32)  # Every 32-byte file digest is representable.
KEYS = tuple(bytes([i]) * 32 for i in range(1, 5))
CONTEXTS = (sha256(b"primary").digest(), sha256(b"alternate").digest())
OPENS = tuple(b"IXO3" + STREAM + bytes.fromhex("0000000001020304") + DIGEST
              + KEYS[2*i] + KEYS[2*i+1] + bytes([i, 0, 0, 0]) for i in range(2))


def receipts(opens):
    return tuple(opening.receipt(SOURCE, raw, CONTEXTS[:i+1]) for i, raw in enumerate(opens))


class Opening(unittest.TestCase):
    def test_exact_bytes_and_receipt_phases(self):
        ready = sha256(b"IPvX/IXO3/ready\0" + b"".join(CONTEXTS)).digest()
        self.assertEqual(opening.ready(*CONTEXTS), ready)
        replies = receipts(OPENS)
        pair = opening.validate(SOURCE, OPENS, CONTEXTS, replies)
        for lane, raw in enumerate(OPENS):
            data, ack = KEYS[2*lane:2*lane+2]
            self.assertEqual(opening.encode(STREAM, TOTAL, DIGEST, data, ack, lane), raw)
            manifest = pair[lane]
            self.assertEqual(manifest, opening.parse(raw, lane))
            self.assertEqual((manifest.stream, manifest.total, manifest.digest, manifest.data,
                              manifest.ack), (STREAM, TOTAL, DIGEST, data, ack))
            message = sha256(b"IPvX/IXO3/open\0" + raw).digest()
            request = sha256(raw).digest()
            self.assertEqual(opening.identity(raw), (message, request))
            result = ready if lane else b""
            expected = (bytes([255])*32 + message + request + bytes([lane+1]) + bytes(7)
                        + len(result).to_bytes(2, "big") + sha256(result).digest() + result)
            self.assertEqual(replies[lane], expected)
            self.assertEqual(len(expected), (138, 170)[lane])

    def test_field_bounds(self):
        fields = dict(stream=STREAM, total=TOTAL, digest=DIGEST, data=KEYS[0], ack=KEYS[1], lane=0)
        for total in (1, 10**9):
            raw = opening.encode(**dict(fields, total=total))
            self.assertEqual(opening.parse(raw, 0).total, total)
        invalid = dict(stream=(bytes(16), STREAM[1:], STREAM+b"x", bytearray(STREAM)),
                       total=(False, True, 0, -1, 10**9+1, 1.0, "1"),
                       digest=(bytes(31), bytes(33), None), data=(bytes(32), KEYS[1], bytes(31)),
                       ack=(bytes(32), KEYS[0], bytes(33)), lane=(False, -1, 2, 0.0))
        for name, values in invalid.items():
            for value in values:
                with self.subTest(field=name, value=value), self.assertRaises(ValueError):
                    opening.encode(**dict(fields, **{name: value}))

    def test_strict_wire_format(self):
        raw = OPENS[0]
        for bad in (None, bytearray(raw), raw[:-1], raw+b"x", b"IXO2"+raw[4:],
                    raw[:4]+bytes(16)+raw[20:], raw[:20]+bytes(8)+raw[28:],
                    raw[:20]+(10**9+1).to_bytes(8, "big")+raw[28:],
                    raw[:60]+bytes(32)+raw[92:], raw[:92]+KEYS[0]+raw[124:],
                    raw[:124]+b"\x02\0\0\0", raw[:125]+b"\x01\0\0",
                    raw[:126]+b"\x01\0", raw[:127]+b"\x01"):
            with self.assertRaises(ValueError):
                opening.parse(bad, 0)
            with self.assertRaises(ValueError):
                opening.identity(bad)
        for lane in (1, False, 0.0):
            with self.assertRaises(ValueError):
                opening.parse(raw, lane)

    def test_pair_must_match_even_with_valid_individual_receipts(self):
        fields = dict(stream=STREAM, total=TOTAL, digest=DIGEST, data=KEYS[2], ack=KEYS[3], lane=1)
        changes = [dict(stream=STREAM[::-1]), dict(total=TOTAL+1), dict(digest=bytes(range(32)))]
        changes += [{role: key} for role in ("data", "ack") for key in KEYS[:2]]
        for change in changes:
            opens = OPENS[0], opening.encode(**dict(fields, **change))
            replies = receipts(opens)
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                opening.validate(SOURCE, opens, CONTEXTS, replies)

    def test_source_and_context_scope(self):
        for source in (False, True, 0, -1, 2**256, 1.0):
            with self.assertRaises(ValueError):
                opening.receipt(source, OPENS[0], CONTEXTS[:1])
        for bad in (bytes(32), bytes(31), bytearray(CONTEXTS[0]), None):
            with self.assertRaises(ValueError):
                opening.receipt(1, OPENS[0], (bad,))
            with self.assertRaises(ValueError):
                opening.ready(CONTEXTS[0], bad)
        for contexts in ((), CONTEXTS[:1], CONTEXTS*2, list(CONTEXTS), CONTEXTS[:1]*2):
            with self.assertRaises(ValueError):
                opening.receipt(1, OPENS[1], contexts)
        with self.assertRaises(ValueError):
            opening.receipt(1, OPENS[0], CONTEXTS)

    def test_no_partial_or_substituted_pair(self):
        replies = receipts(OPENS)
        fields = dict(source=SOURCE, opens=OPENS, contexts=CONTEXTS, receipts=replies)
        for name in ("opens", "contexts", "receipts"):
            pair = fields[name]
            for bad in (None, list(pair), pair[:1], pair*2, pair[::-1], pair[:1]*2):
                with self.subTest(field=name), self.assertRaises(ValueError):
                    opening.validate(**dict(fields, **{name: bad}))
        with self.assertRaises(ValueError):
            opening.validate(1, OPENS, CONTEXTS, replies)
        for i, reply in enumerate(replies):
            for pos in range(len(reply)):
                altered = list(replies)
                altered[i] = reply[:pos] + bytes([reply[pos] ^ 1]) + reply[pos+1:]
                with self.subTest(lane=i, pos=pos), self.assertRaises(ValueError):
                    opening.validate(SOURCE, OPENS, CONTEXTS, tuple(altered))
