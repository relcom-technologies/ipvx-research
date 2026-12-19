"""Observe synchronous edge delivery without opening a network device."""
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from exercise import Pair, bounded, trial
from fixture import BATCH, CASES
from support import PortTest
from transit import Relay, Transit


class Hop(PortTest):
    def test_delivery_between_real_relays_in_both_directions(self):
        frame, current, route = Relay.frame, Relay.current, Transit.route
        events, received = [], []

        def cross(a, b, raw):
            self.assertIs(type(raw), bytes)
            self.assertEqual((a, b), (raw[11], raw[5]))  # Ethernet source and destination
            events.append("hop")
            received.append(bytes(bytearray(raw)))  # Equal bytes in a distinct buffer.
            return received[-1]

        def forward(relay, side, now, raw):
            self.assertIs(raw, received[-1])
            events.append("frame")
            return frame(relay, side, now, raw)

        def check(relay, now):
            events.append("current")
            return current(relay, now)

        def observe(transit, lane, side, now, raw):
            edges = route(transit, lane, side, now, raw)
            for edge, delivered in zip(edges, received[-7:], strict=True):
                self.assertIs(edge, delivered)
            return edges

        with tempfile.TemporaryDirectory() as work, patch.object(Relay, "frame", forward), \
                patch.object(Relay, "current", check), patch.object(Transit, "route", observe):
            for source, fault in CASES:
                with self.subTest(source=source, fault=fault):
                    events.clear()
                    received.clear()
                    result = trial(self.tools, source, fault, Path(work), hop=cross)
                    count = 322 if fault == "prefix7" else 280
                    self.assertEqual(result["trace"]["edges"], count)
                    self.assertEqual(len(received), count)
                    group = ["hop"] + ["frame", "current", "hop"] * 6
                    self.assertEqual(events, group * (count // 7))

    def test_failure_on_third_edge_closes_only_that_path(self):
        def cross(a, b, raw):
            calls.append((a, b))
            if len(calls) != 3:
                return raw
            if fault == "changed":
                return raw[:-1] + bytes([raw[-1] ^ 1])
            if fault == "mutable":
                return bytearray(raw)
            raise OSError("delivery failed")

        for fault in ("changed", "mutable", "error"):
            calls = []
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as work, \
                    bounded(), ExitStack() as children:
                pair = Pair(self.tools, work, "go", os.urandom(16), children, hop=cross)
                raw = bytes.fromhex(pair.tx.request(op="send", now=1000)["frames"][0])
                with patch.object(Relay, "frame", autospec=True, side_effect=Relay.frame) as forward:
                    with self.assertRaisesRegex(ValueError, "transit stopped"):
                        pair.transit.route(0, 0, 1000, raw)
                    with self.assertRaisesRegex(ValueError, "closed lane"):
                        pair.transit.route(0, 0, 1001, raw)
                    self.assertEqual(calls, [(1, 3), (3, 4), (4, 7)])
                    self.assertEqual(forward.call_count, 2)

                now = 1_001_000
                self.assertEqual(pair.tx.request(op="timeout", now=now), {"lane": 1})
                batch = pair.deliver(1, now, pair.send(1, now))
                ack = pair.route(1, 1, now+1, batch["ack"])
                self.assertEqual(pair.tx.request(op="ack", lane=1, now=now+1, frame=ack),
                                 {"end": BATCH, "digest": ""})
