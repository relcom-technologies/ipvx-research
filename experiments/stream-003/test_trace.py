"""Cross-check STREAM-003 accounting against an uninterrupted transfer."""
import unittest

from trace import _plan, path


class LinkBudget(unittest.TestCase):
    def compare(self, total, cut, prefix):
        for source in (1, 2):
            main, other = (path(base, 0, source) for base in (3, 23))
            plan = _plan([dict(nodes=main), dict(nodes=other)], total, cut, prefix)
            self.assertEqual(len(plan), 28)
            # Charge a fault-free object once. Then charge only the traffic
            # that reached each primary link in the interrupted batch.
            data = (total+1279)//1280
            replies = (total+10239)//10240
            interrupted = min(total-cut, 10240)
            ends_file = cut+interrupted == total
            relay = main.index(7)
            for i in range(7):
                primary, backup = main[i:i+2], other[i:i+2]
                first, second = plan[primary], plan[backup]
                before, after = plan[primary[::-1]], plan[backup[::-1]]
                with self.subTest(source=source, total=total, prefix=prefix, link=i):
                    extra = prefix*1280 if prefix and i >= relay else interrupted
                    extra_ack = int(prefix == 0 and i >= relay)
                    packets = data+(extra+1279)//1280
                    self.assertEqual(first[0]+second[0], packets)
                    self.assertEqual(first[1]+second[1], total+extra+138*packets)
                    self.assertEqual(before[0]+after[0], replies+extra_ack)
                    self.assertEqual(before[1]+after[1],
                                     138*(replies+extra_ack)+32*(1+extra_ack*ends_file))
                    # The complete retry starts exactly at the unacknowledged
                    # offset. One final digest always returns on the backup.
                    self.assertEqual(second[1]-138*second[0], total-cut)
                    self.assertEqual(after[1]-138*after[0], 32)
                    self.assertEqual(after[0], replies-cut//10240)

    def test_prefix_retries(self):
        for prefix in (1, 4, 7):
            self.compare(40961, 20480, prefix)
            self.compare(1_000_000_000, 499_998_720, prefix)

    def test_intermediate_ack(self):
        self.compare(40961, 20480, 0)
        self.compare(1_000_000_000, 499_998_720, 0)

    def test_last_ack_one_byte_or_two_full_chunks(self):
        self.compare(40961, 40960, 0)
        self.compare(1_000_000_000, 999_997_440, 0)


if __name__ == "__main__":
    unittest.main()
