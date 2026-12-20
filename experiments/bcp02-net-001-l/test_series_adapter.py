"""Four offline openings through series.run and the unmodified run 6 reader.

The executable check, process, checkpoint providers and loopback replies are
fixtures. No Helios binary, consensus, Sepolia state or permissions are tested.
Runtime bytes reconstructed from the public EVM fixture must match the pinned
deployment hashes. Only the empty selection used by the preflight is exercised.
"""
import json
from pathlib import Path
import socket
import unittest
from unittest.mock import Mock, call, patch

from adapters.bcp02.codec import calldata, hexdata, hx, keccak256
from adapters.bcp02.tests.fixtures import DATA
from lightclient.bcp02.light import LoopbackHTTP
from preflight import bundle_contract, series
from test_beacon import ROOT, UTC, synthetic
from test_bundle_contract import bundle


HEADS = (1001, 1001, 1065, 1097)
INTERVAL = 385


def header(height):
    """Synthetic execution envelope. No assertion about a real state root."""
    return dict(number=hex(height), timestamp=hex(UTC + (height-1001)*12),
                hash=hx(height.to_bytes(32, "big")), parentHash=hx((height-1).to_bytes(32, "big")),
                stateRoot=hx((height+10000).to_bytes(32, "big")))


class SeriesAdapter(unittest.TestCase):
    def setUp(self):
        protocol, record = series.launch.references()
        pins = protocol["contracts"]
        self.addresses = [a.lower() for a in pins["addresses"]]
        # Replace just the ABI-padded immutable addresses in the local EVM
        # outputs. NodeRegistry has none. Both policies bind the registry,
        # and ConnectionPolicy also binds the transit contract.
        original = DATA["addresses"]
        words = {hexdata(old, 20).rjust(32, b"\0"): hexdata(new, 20).rjust(32, b"\0")
                 for old, new in zip(original, self.addresses, strict=True)}
        self.codes, self.links = {}, {}
        for i, old in enumerate(original):
            code = hexdata(DATA["codes"][old])
            self.assertEqual(hx(keccak256(code)), DATA["runtime_hashes"][i])
            self.assertEqual([code.count(k) for k in words], ([0, 0, 0], [5, 0, 0], [6, 3, 0])[i])
            for before, after in words.items():
                code = code.replace(before, after)
            self.assertEqual(hx(keccak256(code)), pins["runtime_keccak256"][i])
            self.codes[self.addresses[i]] = code
        for i, method in ((1, "registry"), (2, "registry"), (2, "transit")):
            data = calldata(method)
            value = DATA["states"]["active"][original[i]+":"+data]
            self.links[self.addresses[i], data] = words[hexdata(value, 32)]

        self.tick = self.operations = self.batches = 0
        self.rows, self.stages, self.probes, self.heights = [], [], [], []
        self.damage = None
        for target in ("socket.socket.connect", "socket.getaddrinfo"):
            self.enterContext(patch(target, side_effect=AssertionError("network forbidden")))
        self.enterContext(patch.object(series.launch, "check", return_value=dict(
            stage="executable_checked", version="helios-cli 0.12.0",
            binary_sha256=record["helios_binary_sha256"])))
        self.get = self.enterContext(patch.object(series.fetch, "get", side_effect=synthetic()))
        self.enterContext(patch.object(series, "free_port"))
        self.child = Mock()
        self.child.poll.return_value = None
        self.start = self.enterContext(patch.object(series, "start", return_value=self.child))
        self.enterContext(patch.object(LoopbackHTTP, "_exchange",
                                       lambda conn, *args: self.exchange(conn, *args)))

    def exchange(self, conn, method, path, body, timeout):
        self.assertEqual((method, path), ("POST", "/"))
        self.assertTrue(0 < timeout <= 3)
        requests = json.loads(body)
        self.operations += len(requests)
        self.batches += 1
        if type(conn) is LoopbackHTTP:
            self.assertEqual([q["method"] for q in requests], ["eth_syncing"])
            self.probes.append(self.tick)
        # The real JSON-RPC batch reader has to restore the request order.
        return [dict(jsonrpc="2.0", id=q["id"], result=self.reply(q["method"], q["params"]))
                for q in reversed(requests)]

    def reply(self, name, params):
        if name == "eth_syncing":
            return False if self.tick % INTERVAL == 0 else {"currentBlock": "0x1"}
        self.assertEqual(self.tick % INTERVAL, 0)
        i = self.tick // INTERVAL
        head = header(HEADS[i])
        if name == "eth_chainId":
            return hex(11155111)
        if name == "web3_clientVersion":
            return "helios-0.12.0"
        target, selector = params
        if name == "eth_getBlockByNumber":
            self.assertIs(selector, False)
            self.heights.append(target)
            if target == "finalized":
                # The head advanced between bootstrap and the first read.
                return header(1000) if len(self.heights) == 1 else head
            return header(int(target, 16))
        if name == "eth_getBlockByHash":
            self.assertEqual(params, [head["hash"], False])
            return head
        self.assertEqual(selector, {"blockHash": head["hash"], "requireCanonical": True})
        if name == "eth_getCode":
            value = self.codes[target]
            selected = target == self.addresses[2]
        else:
            self.assertEqual(name, "eth_call")
            value = self.links[target["to"], target["data"]]
            selected = target["data"] == calldata("transit")
        if i == 3 and name == self.damage and selected:
            value = value[:-1]+bytes([value[-1]^1])
        return hx(value)

    def sleep(self, seconds):
        self.assertEqual(seconds, 5)
        self.tick += seconds

    def invoke(self, contract):
        return series.run(Path("/synthetic/helios"), clock_trusted=True, emit=self.rows.append,
                          diagnostic=self.stages.append, wall=lambda: UTC+800+self.tick,
                          monotonic=lambda: self.tick, sleep=self.sleep, checkpoint_contract=contract)

    def exercise(self, damage, totals, contract=None):
        self.damage = damage
        status = self.invoke(contract)
        self.assertEqual(status, 2 if damage else 0)
        self.child.terminate.assert_called_once_with()
        self.assertEqual(self.stages[-2]["stage"], "cleanup_checked")
        summary = series.cadence.summarize(self.rows)
        self.assertEqual(summary["outcome"], "STOPPED" if damage else "COMPLETED")
        self.assertEqual(self.rows[0]["checkpoint"], ROOT)
        verified = [e for e in self.rows if e["event"] == "verified"]
        n = 3 if damage else 4
        self.assertEqual(len(summary["windows"]), n)
        self.assertEqual([e["block"] for e in verified], list(HEADS[:n]))
        self.assertEqual({e["bootstrap_block"] for e in verified}, {936})
        self.assertEqual([e["age"] for e in verified], [800, 1185, 802, 803][:n])
        self.assertEqual(summary["header_intervals_s"], [0, 768, 384][:n-1])
        self.assertEqual(self.heights, ["finalized", hex(936), "finalized", hex(936),
                                       "finalized", "finalized", hex(1001), "finalized", hex(1065)])
        self.assertEqual(self.probes, list(range(0, 1160 if damage else 1165, 5)))
        self.assertEqual(summary["probes"], len(self.probes))
        # Cross-check the observer's phase counters against the transport.
        phases, validation = [], []
        for event in self.stages:
            if event["stage"] != "observer":
                continue
            if event["event"] in ("bootstrap_start", "read_start"):
                phases.append([])
            elif event["event"] == "rpc":
                phases[-1].append((event["operation"], event["count"]))
            elif event["event"] == "validation":
                validation.append(event["outcome"])
        lookup = ("eth_getBlockByNumber", 1)
        head = [("eth_chainId", 1), ("web3_clientVersion", 1), ("eth_syncing", 1),
                lookup, ("eth_getBlockByHash", 1)]
        deployment = [("eth_getCode", 3), ("eth_call", 3)]
        new = head + [lookup] + deployment
        self.assertEqual(phases, [[lookup, lookup], new, head + deployment, new,
                                  new[:-1] if damage == "eth_getCode" else new])
        self.assertEqual(validation, ["accepted"]*n + (["STATE_UNAVAILABLE"] if damage else []))
        self.assertEqual((self.operations, self.batches), totals)
        if damage:
            self.assertEqual(self.tick, 1155)
            self.assertEqual(summary["failed_opening"]["reason"], "STATE_UNAVAILABLE")

    def test_moving_head_repeat_and_progress(self):
        self.exercise(None, (282, 266))

    def test_explicit_bundle_contract_uses_same_read_path(self):
        self.get.side_effect = (synthetic()[0], bundle())
        self.exercise(None, (282, 266), bundle_contract.SHA256)
        self.assertEqual(self.get.call_args_list, [call(0), call(1)])
        self.assertEqual(self.stages[0]["contract_sha256"], bundle_contract.SHA256)
        self.assertEqual(self.start.call_args.args[3], ROOT)

    def test_default_does_not_retry_as_bundle(self):
        self.get.side_effect = (synthetic()[0], bundle())
        self.assertEqual(self.invoke(None), 2)
        self.assertEqual(self.stages[-1]["reason"], "invalid_format")
        self.assertEqual(self.get.call_args_list, [call(0), call(1)])
        self.start.assert_not_called()

    def test_bundle_does_not_retry_as_default(self):
        self.assertEqual(self.invoke(bundle_contract.SHA256), 2)
        self.assertEqual(self.stages[-1]["reason"], "invalid_bundle")
        self.assertEqual(self.get.call_args_list, [call(0), call(1)])
        self.start.assert_not_called()

    def test_unknown_contract_stops_before_lookup(self):
        self.assertEqual(self.invoke("0"*64), 2)
        self.assertEqual(self.stages[-1]["reason"], "unknown_checkpoint_contract")
        self.get.assert_not_called()
        self.start.assert_not_called()

    def test_fourth_runtime_hash_mismatch(self):
        self.exercise("eth_getCode", (278, 264))

    def test_fourth_immutable_link_mismatch(self):
        self.exercise("eth_call", (281, 265))


if __name__ == "__main__":
    unittest.main()
