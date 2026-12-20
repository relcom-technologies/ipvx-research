"""Cross-check the alternative relay against complete historical lab captures."""
from copy import deepcopy
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import replay


LIBRARY = os.environ.get("IPVX_RELAY")
BUILD = os.environ.get("IPVX_RELAY_SHA")
OLD = replay.STREAM/"evidence"


class Scope(unittest.TestCase):
    def test_incomplete_capture_cannot_be_a_full_comparison(self):
        for args in replay.audit.LARGE:
            with self.assertRaisesRegex(ValueError, "full short capture"):
                replay.replay(OLD/replay.audit.name(*args), *args, None)

    def test_controller_and_worker_clock_sources(self):
        grants = [dict(index=1, start_us=10, end_us=20)]
        records = [(25, b"a"), (36, b"b")]
        self.assertEqual(list(replay._events(1, grants, records, {})),
                         [(20, False, 4_500_010), (25, True, b"a"), (36, True, b"b")])
        row = dict(transit=dict(grants=[[24, 4_500_010, 2, 25, 38]]))
        self.assertEqual(list(replay._events(1, grants, records, row)),
                         [(24, False, 4_500_010), (25, True, b"a"), (36, True, b"b")])
        with self.assertRaisesRegex(ValueError, "outside its local grant"):
            list(replay._events(1, grants, [(23, b"a"), (36, b"b")], row))


@unittest.skipUnless(LIBRARY, "set IPVX_RELAY to the absolute path of a trusted build")
class RelayHistories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        args = 1, 40961, "prefix1"
        cls.original = replay.audit.verified_trace(OLD/replay.audit.name(*args), *args)

    def matrix(self, root, alt_hash=None):
        with patch("socket.socket", side_effect=AssertionError):
            result = replay.series(Path(LIBRARY), root, alt_hash=alt_hash)
        self.assertEqual(len(result["cases"]), 10)
        counts = result["totals"]
        self.assertGreaterEqual(counts["grants"], 120)
        self.assertEqual(counts, dict(ingresses=3052, injections=450, delivered=422,
                                      instances=120, grants=counts["grants"], transit=2630,
                                      held=28, matched=2602, matched_bytes=3_202_828))
        for args, forwarded in zip(replay.audit.SHORT,
                                   (248, 255, 260, 264, 272, 273, 279, 278, 237, 236),
                                   strict=True):
            with self.subTest(case=args):
                row = result["cases"][replay.audit.name(*args)]
                self.assertEqual(row["instances"], 12)
                self.assertEqual(row["matched"], forwarded)
                self.assertEqual(row["held"], {"prefix1": 7, "prefix4": 4}.get(args[2], 1))
        return counts

    def test_stream_003_all_transit_hops(self):
        self.assertEqual(self.matrix(OLD)["grants"], 156)

    @unittest.skipUnless(BUILD, "set IPVX_RELAY_SHA to the recorded Linux library hash")
    def test_replacements_all_transit_hops(self):
        self.matrix(replay.HERE/"evidence", BUILD)

    def test_relay_output_including_new_link_mac(self):
        frame = replay.Relay.frame

        def changed(instance, side, now, raw):
            result = frame(instance, side, now, raw)
            return result[:-1] + bytes([result[-1] ^ 1])

        with patch.object(replay.Relay, "frame", changed):
            with self.assertRaisesRegex(ValueError, "output mismatch"):
                replay._transit(*self.original, Path(LIBRARY))

    def test_onward_arrival_cannot_precede_ingress(self):
        summary, rows, lanes, control = deepcopy(self.original)
        rows[4]["samples"][0]["us"] = rows[3]["samples"][0]["us"]-1
        with self.assertRaisesRegex(ValueError, "onward ingress before relay"):
            replay._transit(summary, rows, lanes, control, Path(LIBRARY))

    def test_missing_onward_frame_cannot_count_as_a_hold(self):
        summary, rows, lanes, control = deepcopy(self.original)
        rows[4]["samples"].pop(0)
        with self.assertRaisesRegex(ValueError, "missing onward ingress"):
            replay._transit(summary, rows, lanes, control, Path(LIBRARY))

    def test_a_held_frame_cannot_count_as_forwarded(self):
        with patch.object(replay, "_suppressed", return_value=False):
            with self.assertRaisesRegex(ValueError, "missing onward ingress"):
                replay._transit(*self.original, Path(LIBRARY))
