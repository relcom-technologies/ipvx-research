"""In-process signed records, synthetic registry and separately advanced clocks."""
from dataclasses import replace
import json
import os
import socket
import unittest
from unittest.mock import patch

from adapters.bcp02.store import Store
from bcp.wire import Reject
from integration.bcp02.tests.cycle_fixture import Chain
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from lightclient.bcp02.tests.test_light import LightChain
from snapshots import SnapshotPort
from state_pipe import PipePort, Publisher


class PipeClock(unittest.TestCase):
    def setUp(self):
        chain = self.chain = LightChain()
        registry = Chain()
        binding = replace(chain.light, addresses=registry.binding.addresses,
                          runtime_hashes=registry.binding.runtime_hashes)
        self.scope = registry.selection

        def exchange(transport, method, path, body, timeout):
            if all(r["method"] in ("eth_call", "eth_getCode") for r in json.loads(body)):
                return registry.exchange(transport, method, path, body, timeout)
            return chain.light_exchange(transport, method, path, body, timeout)

        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        self.enterContext(patch.object(LoopbackHTTP, "_exchange", exchange))
        store = Store(":memory:", binding.fingerprint)
        self.addCleanup(store.close)
        self.start = chain.points[1].timestamp + 1795
        self.utc, self.tick = self.start, 0
        clocks = dict(wall=lambda: self.utc, monotonic=lambda: self.tick)
        source = SnapshotPort(LightAdapter(binding, store), self.scope, **clocks)
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        self.sender = Publisher(source, [writer])
        self.port = PipePort(reader, self.sender.public, binding, self.scope, **clocks)

    def read(self, **fields):
        return self.port.read(self.scope, now=int(self.utc), clock_trusted=True, **fields).view

    def test_publisher_and_consumer_use_the_same_fractional_probe(self):
        # 0.3 is represented just below 300,000,000 ns as a binary float.
        self.tick = 0.3
        cp = self.sender.poll(clock_trusted=True)
        self.assertEqual(self.read().latest.checkpoint, cp)
        self.assertEqual(self.port._tick, 299_999_999)

    def test_small_drifts_accumulate_and_close_the_port(self):
        self.sender.poll(clock_trusted=True)
        for self.tick in (0, 3, 5):
            self.read()
        self.tick = 5.125
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.read()
        self.utc += 5
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.read()

    def test_old_c_cannot_borrow_the_newest_deadline(self):
        old = self.sender.poll(clock_trusted=True)
        self.read()
        self.chain.head = 2
        self.tick, self.utc = 5, self.start+5
        latest = self.sender.poll(clock_trusted=True, barrier=True)
        self.assertEqual(self.read(packet_checkpoint=old).latest.checkpoint, latest)
        self.tick = 6
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.read(packet_checkpoint=old)
        self.assertEqual(self.read().packet.checkpoint, latest)

    def test_suspension_while_decoding_uses_the_second_clock_sample(self):
        self.sender.poll(clock_trusted=True)
        self.read()
        self.tick, self.utc = 5, self.start+5
        self.sender.poll(clock_trusted=True)
        original = self.port._accept

        def delayed(*args):
            original(*args)
            self.tick = 6

        with patch.object(self.port, "_accept", delayed), self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.read()

    def test_n08_unavailability_yields_to_stale_l_even_with_utc_lag(self):
        self.sender.poll(clock_trusted=True)
        self.read()
        self.chain.syncing = {"currentBlock": "0x1"}
        self.tick, self.utc = 5, self.start+5
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.sender.poll(clock_trusted=True, barrier=True)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.read()
        self.tick = 6
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.read()
