import json
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import unittest

from adapters.bcp02.codec import hexdata
from adapters.bcp02.rpc import RPC_METHODS
from bcp.wire import Checkpoint, Reject
from lightclient.bcp02.light import LoopbackEndpoint
from review import encode
from test_registry_scope import capture, replica
from witness import WitnessHTTP, collect_stage


class LoopbackCollection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = capture("--witness")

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
