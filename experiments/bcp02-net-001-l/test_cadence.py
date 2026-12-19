import unittest

from cadence import PIN, summarize, unique


def sample():
    start = 2_000_000_000
    yield dict(event="start", utc=start, mode="read-only-preflight", transactions=0,
               checkpoint="0x"+"01"*32, binary=PIN["helios_binary_sha256"])
    for t in range(0, 1206, 5):
        number = 1+t//400
        yield dict(event="probe", utc=start+t, elapsed_ms=t*1000, ready=t%400 == 0)
        if t%400 == 0:
            yield dict(event="verified", window=number, utc=start+t, elapsed_ms=t*1000+500,
                       block=1000+number, header_time=start+t-800, age=800,
                       block_hash="0x"+f"{number:064x}", state_root="0x"+"02"*32,
                       binding="0x"+"03"*32, profile=PIN["profile"], bootstrap_block=937)
    yield dict(event="end", utc=start+1205, verified_windows=4)


class TestCadence(unittest.TestCase):
    def test_explicit_cutoff_preserves_unclosed_read_without_inventing_duration(self):
        rows = list(sample())[:-2]
        start = rows[0]["utc"]
        rows.extend(dict(event="probe", utc=start+t, elapsed_ms=1000*t, ready=True)
                    for t in range(1205, 2100, 5))
        end = dict(event="cutoff", utc=start+2100, closed_windows=3)
        result = summarize(rows+[end])
        self.assertEqual(result["outcome"], "CUTOFF")
        self.assertEqual(len(result["windows"]), 3)
        self.assertEqual(result["unclosed_window"]["block"], 1004)
        self.assertNotIn("sampled_duration_ms", result["unclosed_window"])
        self.assertIsNone(result["failed_opening"])
        for bad in (dict(end, closed_windows=4), dict(end, closed_windows=2),
                    dict(end, closed_windows=True), dict(end, utc=start+1205),
                    dict(event="end", utc=start+2100, verified_windows=4), None):
            with self.assertRaises(ValueError):
                summarize(rows+[bad])
        with self.assertRaises(ValueError):
            summarize(rows)

    def test_cutoff_without_any_opening(self):
        start = next(sample())
        rows = [start]+[dict(event="probe", utc=start["utc"]+t, elapsed_ms=t*1000, ready=False)
                        for t in range(0, 2100, 5)]
        rows.append(dict(event="cutoff", utc=start["utc"]+2100, closed_windows=0))
        result = summarize(rows)
        self.assertEqual(result["outcome"], "CUTOFF")
        self.assertEqual(result["windows"], [])
        self.assertIsNone(result["unclosed_window"])
        self.assertIsNone(result["unverified_opening_ms"])
        rows[-2]["ready"] = True
        pending = summarize(rows)
        self.assertEqual(pending["outcome"], "CUTOFF")
        self.assertEqual(pending["unverified_opening_ms"], 2095000)
        self.assertIsNone(pending["unclosed_window"])

    def test_late_busy_sample_cannot_complete_a_series(self):
        rows = list(sample())
        for seconds in (2100, 2105):
            end = rows[0]["utc"]+seconds
            rows[-2].update(elapsed_ms=seconds*1000, utc=end)
            rows[-1].update(utc=end)
            with self.assertRaises(ValueError):
                summarize(rows)

    def test_explicit_stop_never_counts_as_a_success_or_a_closed_window(self):
        rows = list(sample())[:-3]
        rows.append(dict(event="stopped", utc=rows[-1]["utc"]+3, reason="STATE_UNAVAILABLE"))
        result = summarize(rows)
        self.assertEqual(result["outcome"], "STOPPED")
        self.assertEqual(len(result["windows"]), 3)
        self.assertEqual(len(result["header_intervals_s"]), 2)
        self.assertEqual(result["failed_opening"]["first_ready_ms"], 1200000)
        with self.assertRaises(ValueError):
            summarize(rows[:-1])

    def test_summary_separates_header_age_from_sampling_times(self):
        result = summarize(list(sample()))
        self.assertEqual(result["ready_intervals_ms"], [400000]*3)
        self.assertEqual(result["previous_header_margin_s"], [600]*3)
        self.assertEqual(result["header_intervals_s"], [400]*3)
        self.assertEqual(result["max_read_ms"], 500)
        self.assertEqual(result["windows"][0]["sampled_duration_ms"], 5000)

    def test_probe_failure_after_verified_read_never_closes_that_window(self):
        rows = list(sample())[:3]
        start = rows[0]["utc"]
        failure = dict(event="probe_failed", utc=start+5, elapsed_ms=5000, cause="rpc")
        end = dict(event="stopped", utc=start+6, reason="STATE_UNAVAILABLE")
        result = summarize([*rows, failure, end])
        self.assertEqual(result["outcome"], "STOPPED")
        self.assertEqual(result["windows"], [])
        self.assertEqual(result["unclosed_window"]["block"], 1001)
        self.assertNotIn("sampled_duration_ms", result["unclosed_window"])
        self.assertIsNone(result["failed_opening"])
        for invalid in ([*rows, end], [*rows, failure],
                        [*rows, failure, failure, end], [*rows, dict(failure, cause="unknown"), end],
                        [*rows[:2], failure, end],
                        [rows[0], dict(failure, utc=start, elapsed_ms=0), end]):
            with self.assertRaises(ValueError):
                summarize(invalid)

    def test_repeated_block_counts_as_another_window_but_not_a_refresh(self):
        rows = list(sample())
        first, second, *_ = [r for r in rows if r["event"] == "verified"]
        second.update(block=first["block"], block_hash=first["block_hash"],
                      header_time=first["header_time"], age=1200)
        result = summarize(rows)
        self.assertEqual(result["header_intervals_s"], [0, 800, 400])
        self.assertEqual(result["previous_header_margin_s"], [600, 200, 600])

    def test_cannot_silently_drop_or_relabel_failed_checks(self):
        for mutation in (lambda r: r.pop(2), lambda r: r.pop(-2), lambda r: r.pop(),
                         lambda r: r[0].update(transactions=False), lambda r: r[2].update(age=1),
                         lambda r: r[2].update(profile=""), lambda r: r[3].update(ready=0),
                         lambda r: r[-3].update(binding="0x"+"11"*32),
                         lambda r: r[3].update(utc=1), lambda r: r[-1].update(event="stopped")):
            rows = list(sample())
            mutation(rows)
            with self.assertRaises(ValueError):
                summarize(rows)
        with self.assertRaises(ValueError):
            unique([("utc", 1), ("utc", 2)])
