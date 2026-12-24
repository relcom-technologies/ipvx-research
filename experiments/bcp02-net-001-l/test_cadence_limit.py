"""Reproduce long failed openings on a synthetic clock with no network I/O."""
from dataclasses import replace
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adapters.bcp02 import reader as adapter
from adapters.bcp02.binding import Limits
from adapters.bcp02.codec import hx
from bcp.wire import Reject
from lightclient.bcp02 import light
from lightclient.bcp02.tests.test_light import LightChain

import cadence
import observe
from test_cadence import sample


class FailedOpening(unittest.TestCase):
    def drive(self, first, *, local):
        """Use the fixture contracts and the actual adapter, budget and batching."""
        chain = LightChain()
        # The fixture normally has neighboring blocks. Bootstrap needs height - 64.
        anchor = replace(chain.points[0], number=chain.points[1].number-64)
        chain.points[0] = anchor
        chain.el[hx(anchor.block_hash)]["number"] = hex(anchor.number)
        binding = replace(chain.light, bootstrap_execution=anchor)
        tick, budgeted, checks = 0, [], 0
        target = 0 if first else 10_000
        origin = chain.points[1].timestamp+100
        clock = SimpleNamespace(monotonic=lambda: tick/1000)
        def wall():
            return origin+(tick+999)/1000

        def sleep(seconds):
            nonlocal tick
            tick += round(seconds*1000)
            self.assertLessEqual(tick, target)

        def exchange(client, method, path, body, timeout):
            nonlocal tick
            requests = json.loads(body)
            if tick >= target:
                self.assertGreaterEqual(timeout, 2.999)
                budgeted.append(len(requests))
                tick += 2999
                if requests[0]["method"] == "eth_call":
                    raise Reject("STATE_UNAVAILABLE")
            chain.syncing = {"busy": 1} if tick == 5000 else False
            if not first and tick >= target:
                chain.head = 2
            return chain.light_exchange(client, method, path, body, timeout)

        check_code = adapter.no_proxy_opcodes

        def verify_code(code):
            nonlocal tick, checks
            check_code(code)
            if local and tick >= target:
                # Model local code checks inside the shared adapter budget.
                tick += 2002
                checks += 1

        def bind(**kwargs):
            nonlocal tick
            if local and tick >= target:
                # Binding verification precedes the adapter clock.
                tick += 10
            return binding

        rows = [dict(next(sample()), utc=origin)]
        with patch("socket.socket.connect", side_effect=AssertionError("network")), \
                patch.object(light.LoopbackHTTP, "_exchange", exchange), \
                patch.object(adapter, "time", clock), patch.object(light, "time", clock), \
                patch.object(adapter, "no_proxy_opcodes", verify_code), \
                patch.object(observe, "run6_binding", return_value=binding), \
                patch("reader.run6_binding", side_effect=bind), \
                self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            observe.observe(binding.checkpoint_cl_root, binding.client_binary_sha256,
                            emit=rows.append, clock_trusted=True, wall=wall,
                            monotonic=clock.monotonic, sleep=sleep)
        rows.append(dict(event="stopped", utc=int(wall()), reason="STATE_UNAVAILABLE"))
        # Three or one standalone calls, then twelve operations in eight batches.
        self.assertEqual(budgeted, [1]*(3 if first else 1)+[1]*6+[3, 3])
        self.assertEqual(checks, 3 if local else 0)
        self.assertEqual(Limits().deadline_seconds, 30)
        self.assertLess(8*2999 + checks*2002, 30_000)
        with patch.dict(cadence.PIN, profile=hx(binding.profile)):
            result = cadence.summarize(rows)
            self.assertEqual(result["outcome"], "STOPPED")
            self.assertEqual(result["failed_opening"]["first_ready_ms"], target)
            self.assertEqual(len(result["windows"]), 0 if first else 1)
            if local:
                self.assertEqual(rows[-1]["utc"]-rows[-2]["utc"], 40 if first else 34)
                rows[-1]["utc"] += 1
                with self.assertRaisesRegex(ValueError, "stop time"):
                    cadence.summarize(rows)

    def test_slow_first_read_without_local_delay(self):
        self.drive(True, local=False)

    def test_first_and_following_read_bounds(self):
        for first in (True, False):
            with self.subTest(first=first):
                self.drive(first, local=True)

    def test_no_extension_for_late_reads_or_probe_failure(self):
        start, probe = list(sample())[:2]
        utc = start["utc"]
        stop = dict(event="stopped", utc=utc+2135, reason="STATE_UNAVAILABLE")
        opening = dict(probe, elapsed_ms=2_098_000, utc=utc+2098)
        prior = dict(probe, ready=False)
        self.assertEqual(cadence.summarize([start, prior, opening, stop])["outcome"], "STOPPED")
        with self.assertRaisesRegex(ValueError, "stop time"):
            cadence.summarize([start, prior, opening, dict(stop, utc=utc+2136)])
        failure = dict(event="probe_failed", cause="invalid_status", elapsed_ms=0, utc=utc)
        with self.assertRaisesRegex(ValueError, "stop time"):
            cadence.summarize([start, failure, dict(stop, utc=utc+32)])

    def test_in_flight_verification_and_cutoff_keep_their_limits(self):
        start, probe, verified = list(sample())[:3]
        utc = start["utc"]
        rows = [start, dict(probe, ready=False),
                dict(probe, elapsed_ms=2_099_000, utc=utc+2099)]
        verified.update(elapsed_ms=2_130_000, utc=utc+2130, header_time=utc+1330)
        end = dict(event="cutoff", utc=utc+2130, closed_windows=0)
        result = cadence.summarize([*rows, verified, end])
        self.assertEqual(result["outcome"], "CUTOFF")
        self.assertEqual(result["unclosed_window"]["verified_ms"], 2_130_000)
        with self.assertRaisesRegex(ValueError, "clock mismatch"):
            cadence.summarize([*rows, dict(verified, elapsed_ms=2_130_001), end])
        with self.assertRaisesRegex(ValueError, "incomplete cutoff"):
            cadence.summarize([*rows, dict(end, utc=utc+2131)])
