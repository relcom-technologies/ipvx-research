"""Synthetic envelopes only. The copy cannot authenticate their contents."""
import unittest

from archive11 import BODY, UPDATE, recover, wrap


def frame(slot, height):
    mask = (15, 14, 13, 11, 7, 14, 13, 11)[height-1]
    body = BODY.pack(b"IXB1", b"p"*32, height, 2000000000+3*(height-1),
                     b"a"*32, b"b"*32, b"c"*20, b"d"*32)
    # Deliberately invalid signatures and proof material must pass unchanged.
    record = body+bytes([mask])+bytes([height])*(64*mask.bit_count())
    data = UPDATE.pack(b"IXU2", slot, 1 if height >= 6 else 0, len(record))
    return wrap(slot, data+record+b"s"*556)


class Archive(unittest.TestCase):
    def test_exact_three(self):
        for target in (3, 4):
            for n in (5, 6, 8):
                prefix = b"".join(frame(7-target, h) for h in range(1, n+1))
                self.assertEqual(recover(prefix, target), [frame(target, h) for h in range(n-2, n+1)])

    def test_scope_and_order(self):
        records = [frame(3, h) for h in range(1, 9)]
        prefix = b"".join(records[:5])
        for bad in (prefix[:-1], prefix+b"x", b"".join(records[:7]), b"".join(records[:4]),
                    b"".join(records[:4])+frame(4, 5), b"".join(records[:4])+frame(3, 4)):
            with self.assertRaises(ValueError):
                recover(bad, 4)
        for target in (3, 1, True):
            with self.assertRaises(ValueError):
                recover(prefix, target)
        for index in (14, 18, 21, 22, 22+BODY.size):
            bad = bytearray(prefix)
            bad[index] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                recover(bytes(bad), 4)


if __name__ == "__main__":
    unittest.main()
