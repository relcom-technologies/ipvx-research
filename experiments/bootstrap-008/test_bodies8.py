"""Check staged messages against the public BOOTSTRAP-007 transcripts."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bodies8
from bodies8 import messages, verify_initial
from verify_boot import records


def fixture(source=1, mask=15):
    root = HERE.parent / "bootstrap-007" / "evidence" / f"{source}-{mask}"
    local = (root / "local.bin").read_bytes()
    enrollment = (root / "enroll.bin").read_bytes()
    votes = (root / "votes.bin").read_bytes()
    initial = [votes[i:i+65] for i in range(0, len(votes), 129)]
    final = [votes[i:i+1] + votes[i+65:i+129] for i in range(0, len(votes), 129)]
    frames, _ = records((root / "boot.pcap").read_bytes(), 15)
    first, second = (b"IPvX/BOOTSTRAP-001\0" + frames[i][22:190] for i in (8, 12))
    return local, enrollment, first, second, initial, final


def flip(raw, index):
    data = bytearray(raw)
    data[index] ^= 1
    return bytes(data)


class Bodies(unittest.TestCase):
    def test_both_directions_all_quorums(self):
        for source in (1, 2):
            for mask in (7, 11, 13, 14, 15):
                with self.subTest(source=source, mask=mask):
                    local, enrollment, first, second, votes, _ = fixture(source, mask)
                    self.assertEqual(messages(local, enrollment, source), (first, second))
                    self.assertIsNone(verify_initial(local, first, b"".join(reversed(votes))))
                    same, other = messages(local, enrollment, 3-source)
                    self.assertEqual(same, first)
                    self.assertNotEqual(other, second)

    def test_no_withdrawal_is_computed_without_source(self):
        local, enrollment, first, *_ = fixture()
        with patch.object(bodies8.audit7, "registry", wraps=bodies8.audit7.registry) as registry:
            self.assertEqual(messages(local, enrollment, None), (first, None))
        registry.assert_called_once()
        self.assertIsNone(registry.call_args.args[1])

    def test_scope_and_pins(self):
        local, enrollment, first, _, votes, _ = fixture()
        for source in (False, True, 0, 3, -1, 1.0, "2", b"1"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                messages(local, enrollment, source)
        for bad in (None, bytearray(local), local[:-1], local+b"x", flip(local, 0),
                    local[:4]+bytes(32)+local[36:], local[:36]+bytes(20)+local[56:],
                    local[:56]+local[88:120]+local[88:], flip(local, -1)):
            with self.assertRaises(ValueError):
                messages(bad, enrollment, None)
            with self.assertRaises(ValueError):
                verify_initial(bad, first, b"".join(votes))

    def test_enrollment_order_keys_and_signatures(self):
        local, enrollment, *_ = fixture()
        for bad in (None, bytearray(enrollment), enrollment[:-1], enrollment+b"x",
                    enrollment[294:]+enrollment[:294], fixture(2)[1]):
            with self.assertRaises(ValueError):
                messages(local, bad, None)
        for slot in range(4):
            for field in (0, 14, 18, 19, 51, 83, 97, 101, 102, 134, 166, 198, 293):
                with self.subTest(slot=slot, field=field), self.assertRaises(ValueError):
                    messages(local, flip(enrollment, slot*294+field), 1)
        # A device signing key must not also be accepted as a witness key.
        conflict = local[:56] + enrollment[166:198] + local[88:]
        with self.assertRaisesRegex(ValueError, "roster keys"):
            messages(conflict, enrollment, None)

    def test_strict_quorum(self):
        local, _, first, _, votes, _ = fixture()
        raw = b"".join(votes)
        for bad in (None, bytearray(raw), raw[:130], raw[:-1], raw+b"x", raw+votes[0],
                    raw[:195]+votes[0], b"\0"+raw[1:], b"\x05"+raw[1:],
                    raw[:1]+raw[66:130]+raw[65:]):
            with self.assertRaises(ValueError):
                verify_initial(local, first, bad)
        for i in range(4):
            with self.subTest(slot=i), self.assertRaises(ValueError):
                verify_initial(local, first, flip(raw, 65*i+64))

    def test_bind_to_initial_message(self):
        local, _, first, second, votes, final = fixture()
        for bad in (None, bytearray(first), first[:-1], first+b"x", flip(first, 0),
                    flip(first, -1), second, fixture(2)[2]):
            with self.assertRaises(ValueError):
                verify_initial(local, bad, b"".join(votes))
        with self.assertRaises(ValueError):
            verify_initial(local, second, b"".join(final))
        with self.assertRaises(ValueError):
            verify_initial(local, first, b"".join(final))


if __name__ == "__main__":
    unittest.main()
