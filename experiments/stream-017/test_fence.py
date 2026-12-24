"""STREAM-017 deterministic clock tests. No clocks, workers or registry I/O."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"bcp02-net-001-l"))
from freshness import ClockFence
from bcp.state import Attestation, Snapshot, StateView
from bcp.wire import Checkpoint, Reject


NS = 1_000_000_000
BASE = 1_800_000_000
STAMP = BASE - 1790
START = 37*NS
SETUP = 2_040_320_000
END = START + 11*NS
PROFILE = b"p"*32
ATTESTED = Attestation(True, True, True, True, True, "finalized", False, False, True, True)


def view(c=STAMP, l=None):
    """Reconstruct independent synthetic reads, including repeated headers."""
    def snapshot(number, stamp):
        point = Checkpoint(number, bytes([number])*32, b"r"*32, stamp)
        return Snapshot(PROFILE, point, {}, {}, {})

    packet = snapshot(1, c)
    return StateView(packet, packet if l is None else snapshot(2, l), ATTESTED)


class FenceTests(unittest.TestCase):
    def setUp(self):
        self.fence = ClockFence()
        self.sample(START)

    def sample(self, tick, correction=0):
        wall = BASE*NS + (tick-START) + correction
        return self.fence.sample_ns(tick, wall, clock_trusted=True)

    def checked(self, pair, now):
        pair.check(PROFILE, pair.packet.checkpoint, now)
        return self.fence.until_ns(pair)

    def test_reopening_with_slow_utc_does_not_restart_the_budget(self):
        absolute = self.checked(view(), BASE)
        self.assertEqual(absolute, END)
        for origin, expected in ((START+SETUP, 8_959_680), (START+9*NS, 2_000_000),
                                 (END-1000, 1)):
            _, utc = self.sample(origin, -NS)
            pair = view()
            self.assertEqual(self.checked(pair, utc), absolute)
            self.assertEqual(self.fence.worker_limit_us(pair, origin), expected)
            self.assertEqual(self.fence.worker_limit_us(pair, START+SETUP), 8_959_680)

        _, utc = self.sample(END-1, -NS)
        self.assertEqual(self.checked(view(), utc), absolute)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.fence.worker_limit_us(view(), END-1)

        # Both views still pass the ordinary integer UTC check at the boundary.
        for tick in (END, END+1):
            _, utc = self.sample(tick, -NS)
            self.assertEqual(utc, STAMP+1800)
            for pair in (view(), view(l=STAMP+1)):
                pair.check(PROFILE, pair.packet.checkpoint, utc)
                with self.assertRaisesRegex(Reject, "STATE_STALE"):
                    self.fence.until_ns(pair)
                with self.assertRaisesRegex(Reject, "STATE_STALE"):
                    self.fence.worker_limit_us(pair, tick)
        latest = view(l=STAMP+1).latest
        fresh = StateView(latest, latest, ATTESTED)
        self.assertEqual(self.checked(fresh, utc), END+NS)
        self.assertEqual(self.fence.worker_limit_us(fresh, START+SETUP), 9_959_680)

    def test_worker_stops_at_rounded_cutoff_before_header_expires(self):
        origin = START+1
        self.sample(origin)
        self.assertEqual(self.fence.worker_limit_us(view(), origin), 10_999_999)
        self.sample(END-1000)
        self.assertEqual(self.fence.worker_limit_us(view(), origin), 10_999_999)
        self.sample(END-999)
        self.assertEqual(self.fence.until_ns(view()), END)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.fence.worker_limit_us(view(), origin)

    def test_worker_origin_and_190_second_cap(self):
        pair = view(BASE)
        for bad in (True, -1, 0.0, "0", START+1):
            with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
                self.fence.worker_limit_us(pair, bad)
        self.sample(START+190*NS-1)
        self.assertEqual(self.fence.worker_limit_us(pair, START), 190_000_000)
        self.sample(START+190*NS)
        self.assertEqual(self.checked(pair, BASE+190), START+1801*NS)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.fence.worker_limit_us(pair, START)

    def test_peak_shortens_both_headers_and_survives_new_views(self):
        self.assertEqual(self.checked(view(), BASE), END)
        self.sample(START, 5*NS)
        self.assertEqual(self.checked(view(), BASE+5), END-5*NS)
        self.sample(START, 0)
        self.assertEqual(self.checked(view(l=STAMP+1), BASE), END-5*NS)
        self.assertEqual(self.checked(view(STAMP+1, STAMP), BASE), END-5*NS)
        self.assertEqual(self.checked(view(STAMP+1), BASE), END-4*NS)
        self.assertEqual(self.checked(view(), BASE), END-5*NS)

    def test_subsecond_offset_and_last_included_nanosecond(self):
        self.sample(START+NS, 750_000_001)
        cutoff = END-750_000_001
        self.assertEqual(self.checked(view(), BASE+1), cutoff)
        _, utc = self.sample(cutoff-1, 750_000_001)
        self.assertEqual(self.checked(view(), utc), cutoff)
        self.sample(cutoff, 750_000_001)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.fence.until_ns(view())

    def test_future_limit_and_bad_timestamps(self):
        for c, l in ((BASE+5, BASE), (BASE, BASE+5)):
            self.assertEqual(self.checked(view(c, l), BASE), START+1801*NS)
        for c, l in ((BASE+6, BASE), (BASE, BASE+6)):
            with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
                self.fence.until_ns(view(c, l))
        for bad in (True, float(STAMP), -1, 2**64, "0"):
            for pair in (view(bad), view(l=bad)):
                with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
                    self.fence.until_ns(pair)

    def test_drift_against_first_and_previous_samples_in_both_directions(self):
        for sign in (-1, 1):
            for correction in (sign*(5*NS+1), -sign):
                with self.subTest(sign=sign, correction=correction):
                    self.fence = ClockFence()
                    self.sample(START)
                    self.sample(START+10*NS, sign*5*NS)
                    with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
                        self.sample(START+20*NS, correction)
                    self.assert_closed(self.fence)

    def assert_closed(self, fence):
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            fence.until_ns(view())
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            fence.sample(60, BASE+23, clock_trusted=True)

    def test_uninitialized_reversed_and_untrusted_clocks(self):
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            ClockFence().until_ns(view())
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.sample(START-1)
        self.assert_closed(self.fence)
        for trust in (False, None, 1):
            fence = ClockFence()
            fence.sample(37, BASE, clock_trusted=True)
            with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
                fence.sample_ns(START, BASE*NS, clock_trusted=trust)
            self.assert_closed(fence)

    def test_seconds_are_truncated_before_offset_comparison(self):
        fence = ClockFence()
        # The binary float 0.3 is slightly below three tenths.
        self.assertEqual(fence.sample(0.3, BASE+0.25, clock_trusted=True),
                         (299_999_999, BASE))
        self.assertEqual(fence.until_ns(view()), 11_049_999_999)
        self.assertEqual(fence.sample_ns(300_000_000, BASE*NS+250_000_001,
                                         clock_trusted=True), (300_000_000, BASE))

    def test_invalid_readings_close_the_reader(self):
        for ns in (False, True):
            for bad in (True, None, -1, "0", float("nan"), float("inf"),
                        (2**64)*NS if ns else 2**64, 1.0 if ns else -0.1):
                for args in ((bad, 0), (0, bad)):
                    with self.subTest(ns=ns, args=args):
                        fence = ClockFence()
                        read = fence.sample_ns if ns else fence.sample
                        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
                            read(*args, clock_trusted=True)
                        self.assert_closed(fence)


if __name__ == "__main__":
    unittest.main()
