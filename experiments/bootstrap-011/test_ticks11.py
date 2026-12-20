"""Clock arithmetic on the supported grid, separately from route evidence."""
import unittest

from ticks11 import seconds


class TickGrid(unittest.TestCase):
    def test_domain(self):
        for invalid in (-1, 1000*(1 << 32), True, 0.1, None):
            with self.assertRaises(ValueError):
                seconds(invalid)

    def test_boundaries(self):
        for offset in (0, 4000, 1000*((1 << 32)-302)):
            for sub in range(1000):
                ms = offset+sub
                moment = seconds(ms)
                self.assertLess(moment, seconds(ms+1))
                self.assertEqual(int(moment*(1 << 20)), (ms << 20)//1000)
                for lifetime in (1, 5, 30, 60, 300):
                    limit = ms+1000*lifetime
                    self.assertLess(seconds(limit-1), moment+lifetime)
                    self.assertEqual(seconds(limit), moment+lifetime)
                    self.assertGreater(seconds(limit+1), moment+lifetime)

    def test_reported_timestamp(self):
        self.assertEqual(seconds(4310)+5, seconds(9310))
