import json
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import hexdata
from adapters.bcp02.rpc import RPC_METHODS
from bcp.wire import Checkpoint, Reject
from lightclient.bcp02.light import LoopbackEndpoint
from review import encode
from test_registry_scope import capture, replica
import witness
from witness import WitnessHTTP, collect_stage, prefetch


class LoopbackCollection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = capture("--witness")

    def test_one_finalized_block_measurement_uses_newest_nonempty_ancestor(self):
        from preflight.block_witness import measure
        fixture = self.fixture
        call = fixture["calls"][21]
        blocks = {int(b["number"], 16): b for b in [call["rpcBlock"], *fixture["laterHeaders"]]}
        tip = blocks[130]
        requests = []
        class RPC:
            def batch(self, calls, timeout):
                result = []
                for method, params in calls:
                    requests.append((method, params))
                    if method == "eth_getBlockReceipts":
                        result.append([call["rpc"]])
                    elif method == "eth_chainId":
                        result.append(hex(11155111))
                    elif method == "web3_clientVersion":
                        result.append("helios-0.12.0")
                    else:
                        b = tip if method == "eth_getBlockByHash" or params[0] == "finalized" else blocks[int(params[0],16)]
                        result.append(b if params[1] else {**b, "transactions": [tx["hash"] for tx in b["transactions"]]})
                return result
        log = []
        rpc = RPC()
        report = measure(rpc, rpc, now=lambda:int(tip["timestamp"],16)+24, stage=lambda name, **_:log.append(name))
        self.assertEqual((report["block"], report["finalized_height"], report["descendants"]), (122, 130, 8))
        self.assertEqual(report["proven_indices"], [0])
        self.assertEqual(report["receipts_root"], call["rpcBlock"]["receiptsRoot"])
        self.assertEqual(log[-1], "root_reconstruction")
        self.assertEqual([p for m,p in requests if m=="eth_getBlockReceipts"], [["0x7a"]])

    def test_receipt_at_122_reaches_checkpoint_130_over_loopback(self):
        fixture = self.fixture
        call = fixture["calls"][21]
        blocks = {int(b["number"], 16): b for b in [call["rpcBlock"], *fixture["laterHeaders"]]}
        tip = fixture["later"]["anchor"]
        cp = Checkpoint(tip["blockNumber"], hexdata(tip["blockHash"]), hexdata(tip["stateRoot"]), tip["timestamp"])
        targets = [(122, hexdata(call["block"]), 0, hexdata(call["hash"]))]
        previous = encode(fixture["proofs"][:21])
        seen = []
        changed = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                (req,) = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                method, params = req["method"], req["params"]
                height = int(params[0], 16)
                seen.append((method, *params))
                if method == "eth_getBlockReceipts":
                    result = [{**call["rpc"], **changed.get("receipt", {})}]
                else:
                    result = {**blocks[height], **changed.get(height, {})}
                body = encode([dict(jsonrpc="2.0", id=req["id"], result=result)])
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.01))
            thread.start()
            try:
                endpoint = LoopbackEndpoint(f"http://127.0.0.1:{server.server_port}")
                binding = replace(replica(fixture).binding, endpoint=endpoint)
                def collect():
                    return collect_stage(binding, cp, targets, previous=previous, timeout=15)
                paths = json.loads(collect())
                self.assertEqual(paths[:-1], json.loads(previous))
                self.assertEqual(paths[-1], fixture["later"]["evidence"])
                self.assertEqual(seen, [("eth_getBlockByNumber", hex(h), h == 122)
                                        for h in range(130, 121, -1)] + [("eth_getBlockReceipts", "0x7a")])
                # Even a plausible HTTP reply must match the pinned header, both
                # tries, and every intervening hash before any output is returned.
                for field, update in [(126, dict(gasUsed="0x1")), (129, dict(parentHash=blocks[128]["parentHash"])),
                                      ("receipt", dict(cumulativeGasUsed="0x15"))]:
                    changed[field] = update
                    with self.assertRaises(Reject):
                        collect()
                    changed.clear()
                self.assertNotIn("eth_getBlockReceipts", RPC_METHODS)
                with self.assertRaises(Reject):
                    WitnessHTTP(endpoint).batch([("eth_sendRawTransaction", [])], 1)
            finally:
                server.shutdown()
                thread.join()

    def test_setup_collection_continues_across_short_windows(self):
        """Modelled time from 20 December: a 20 s window, 77 ms lookups, 0.98 s per block."""
        fixture = self.fixture
        calls, later = fixture["calls"], fixture["later"]
        rows = [c["rpcBlock"] for c in calls[:22]] + fixture["laterHeaders"]
        blocks = {int(b["number"], 16): b for b in rows}
        binding = replica(fixture).binding
        places = [(101+i, hexdata(c["block"]), 0, hexdata(c["hash"])) for i, c in enumerate(calls[:21])]
        tip = later["anchor"]
        cp = Checkpoint(tip["blockNumber"], hexdata(tip["blockHash"]), hexdata(tip["stateRoot"]), tip["timestamp"])
        earlier = blocks[126]
        head = Checkpoint(126, hexdata(earlier["hash"]), hexdata(earlier["stateRoot"]), int(earlier["timestamp"], 16))
        # The EVM fixture built these paths itself, below block 121.
        tail = [later["evidence"]["header"], *later["evidence"]["descendants"]]
        expected = [dict(p, descendants=p["descendants"]+tail) for p in fixture["proofs"][:21]]
        clock = SimpleNamespace(seconds=0.0)
        seen = []
        real = witness.convert

        def batch(requests, timeout):
            (method, params), = requests
            height = int(params[0], 16)
            seen.append((method, height))
            clock.seconds += 0.077
            return [[calls[height-101]["rpc"]] if method == "eth_getBlockReceipts" else blocks[height]]

        def convert(request, timeout):
            clock.seconds += 0.98 if "block" in request else 0
            return real(request, timeout)

        rpc = SimpleNamespace(batch=batch)
        self.enterContext(patch.object(witness, "time", SimpleNamespace(monotonic=lambda: clock.seconds)))
        self.enterContext(patch.object(witness, "convert", convert))

        def collect(**options):
            return collect_stage(binding, cp, places, **dict(dict(timeout=20, transport=rpc), **options))

        # From an empty start the window always closes first, and nothing is kept.
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            collect()
        seen.clear()
        cache = {}
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            prefetch(binding, head, places, cache=cache, timeout=20, transport=rpc)
        first = set(seen[:-2])  # the last block did not finish
        self.assertGreater(len(cache), 0)
        seen.clear()
        start = clock.seconds
        self.assertEqual(json.loads(collect(cache=cache)), expected)
        self.assertLess(clock.seconds-start, 20)
        self.assertFalse(first.intersection(seen))
        seen.clear()
        self.assertEqual(json.loads(collect(cache=cache)), expected)
        self.assertEqual(seen, [])

        # A cached path answers only for the same call.
        wrong = [*places[:-1], (*places[-1][:3], b"w"*32)]
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            collect_stage(binding, cp, wrong, timeout=20, transport=rpc, cache=dict(cache))
        # A bad cached header stops this attempt and cannot stop the next one.
        fields, *rest = cache[head.block_hash]
        cache[head.block_hash] = (dict(fields, gasUsed="0x1"), *rest)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            collect(cache=cache)
        self.assertEqual(cache, {})
