"""Synthetic gates, real observer, binding and cadence. Never start a client."""
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import unittest
from unittest.mock import Mock, call, patch

from bcp.wire import Checkpoint, Reject
from preflight import series
from test_beacon import EPOCH, ROOT, UTC, synthetic


DIGEST = series.cadence.PIN["helios_binary_sha256"]


class Series(unittest.TestCase):
    def setUp(self):
        self.tick = self.offset = 0
        self.rows, self.stages = [], []
        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        self.check = self.enterContext(patch.object(series.launch, "check", return_value=dict(
            stage="executable_checked", version="helios-cli 0.12.0", binary_sha256=DIGEST)))
        self.get = self.enterContext(patch.object(series.fetch, "get", side_effect=synthetic()))
        self.port = self.enterContext(patch.object(series, "free_port"))
        self.child = Mock()
        self.child.poll.return_value = None
        self.start = self.enterContext(patch.object(series, "start", return_value=self.child))
        self.enterContext(patch.object(series.observe.LoopbackHTTP, "_exchange", self.exchange))
        self.cp = Checkpoint(1000, b"x"*32, b"y"*32, UTC)
        self.read = self.enterContext(patch.object(series.observe, "recheck_deployment",
                                                  return_value=self.cp))
        self.ready = lambda: self.tick % 10 == 0

    def exchange(self, method, path, body, timeout):
        self.assertEqual((method, path, timeout), ("POST", "/", 3))
        q, = json.loads(body)
        if q["method"] == "eth_syncing":
            result = False if self.ready() else {"currentBlock": "0x1"}
        else:
            self.assertEqual(q["method"], "eth_getBlockByNumber")
            number, full = q["params"]
            self.assertIn(number, ("finalized", hex(1000-64)))
            self.assertIs(full, False)
            head = number == "finalized"
            result = dict(number=hex(1000) if head else number, timestamp=hex(UTC if head else UTC-800),
                          hash="0x"+("78" if head else "12")*32, stateRoot="0x"+"79"*32,
                          parentHash="0x"+"21"*32)
        return [dict(jsonrpc="2.0", id=q["id"], result=result)]

    def sleep(self, seconds):
        self.assertGreater(seconds, 0)
        self.tick += seconds

    def collect(self, row):
        if row["event"] in ("end", "stopped", "cutoff"):
            self.assertEqual(self.stages[-1]["stage"], "cleanup_checked")
            self.assertFalse(self.start.call_args.args[-1].exists())
        self.rows.append(row)

    def invoke(self, trusted=True):
        return series.run(Path("/stand/helios"), clock_trusted=trusted,
                          emit=self.collect, diagnostic=self.stages.append,
                          wall=lambda: UTC+800+self.tick+self.offset,
                          monotonic=lambda: self.tick, sleep=self.sleep)

    def outcome(self, expected, count):
        summary = series.cadence.summarize(self.rows)
        self.assertEqual((summary["outcome"], len(summary["windows"])), (expected, count))
        payload = "".join(json.dumps(r, sort_keys=True, separators=(",", ":"))+"\n" for r in self.rows)
        self.assertEqual(self.stages[-1], dict(stage="series_result", utc=UTC+800+self.tick,
                         outcome=expected, closed_windows=count, trace_sha256=sha256(payload.encode()).hexdigest()))
        self.child.terminate.assert_called_once_with()
        self.child.wait.assert_called_once_with(timeout=5)
        self.assertEqual(self.port.call_args_list, [call(), call(), call(after=True)])
        return summary

    def test_closed_windows_and_consistent_start(self):
        self.assertEqual(self.invoke(), 0)
        self.outcome("COMPLETED", 4)
        self.assertEqual(self.get.call_args_list, [call(0), call(1)])
        self.assertEqual(self.start.call_count, 1)
        self.assertEqual(self.start.call_args.args[3], ROOT)
        self.assertEqual(self.rows[0]["checkpoint"], ROOT)
        self.assertEqual(self.read.call_count, 4)
        for args, kwargs in self.read.call_args_list:
            self.assertEqual(args[0].checkpoint_cl_root, bytes.fromhex(ROOT[2:]))
            self.assertEqual(args[0].client_binary_sha256.hex(), DIGEST)
            self.assertIs(kwargs["clock_trusted"], True)
        events = [r for r in self.stages if r["stage"] == "observer"]
        self.assertEqual([r["event"] for r in events], ["bootstrap_start", "rpc", "rpc"]+["read_start"]*4)
        for rpc in events[1:3]:
            self.assertEqual((rpc["operation"], rpc["outcome"]), ("eth_getBlockByNumber", "reply"))

    def test_failed_fourth_read_stops_immediately(self):
        self.read.side_effect = [self.cp]*3+[Reject("STATE_UNAVAILABLE")]
        self.assertEqual(self.invoke(), 2)
        summary = self.outcome("STOPPED", 3)
        self.assertEqual(summary["failed_opening"]["first_ready_ms"], 30000)
        self.assertEqual((self.read.call_count, self.tick), (4, 30))

    def test_fourth_opening_is_not_completion(self):
        self.ready = lambda: self.tick >= 30 or self.tick % 10 == 0
        self.assertEqual(self.invoke(), 2)
        summary = self.outcome("CUTOFF", 3)
        self.assertIsNotNone(summary["unclosed_window"])
        self.assertEqual((self.read.call_count, self.tick), (4, 2100))

    def test_prior_point_is_not_a_match(self):
        self.get.side_effect = (synthetic()[0], synthetic(EPOCH-1)[1])
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1], dict(stage="checkpoint_disagreement", reason="root_mismatch",
                                              relation="point_behind", utc=UTC+800))
        self.assertNotIn(ROOT, str(self.stages))
        self.assertFalse(self.rows)
        self.start.assert_not_called()

    def test_clock_and_executable_before_sources(self):
        self.assertEqual(self.invoke(False), 2)
        self.check.assert_not_called()
        self.check.side_effect = series.launch.Refused("mount_noexec")
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1]["reason"], "mount_noexec")
        self.get.assert_not_called()

    def test_no_retry_or_fallback(self):
        self.get.side_effect = series.fetch.SourceError("tls_error")
        self.assertEqual(self.invoke(), 2)
        self.get.assert_called_once_with(0)
        self.assertEqual(self.stages[-1]["reason"], "tls_error")
        self.start.assert_not_called()

    def test_wall_jump_during_lookup(self):
        def jump(index):
            self.offset += 3
            return synthetic()[index]
        self.get.side_effect = jump
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1]["reason"], "clock_untrusted")
        self.start.assert_not_called()

    def test_child_exit_is_terminal(self):
        self.child.poll.return_value = 1
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1]["reason"], "helios_exited")
        self.assertFalse(self.rows)
        self.read.assert_not_called()
        self.child.terminate.assert_not_called()

    def test_invalid_claim_never_reaches_end(self):
        with patch.object(series.observe, "observe", return_value=4):
            self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1]["reason"], "invalid_trace")
        self.assertEqual([r["event"] for r in self.rows], ["start"])
        self.child.terminate.assert_called_once()

    def test_shutdown_failure_prevents_completion(self):
        self.child.wait.side_effect = [subprocess.TimeoutExpired("helios", 5), -9]
        self.assertEqual(self.invoke(), 2)
        self.child.kill.assert_called_once()
        self.assertEqual(self.stages[-1]["reason"], "forced_shutdown")
        self.assertFalse(self.start.call_args.args[-1].exists())
        self.assertNotIn("end", [r["event"] for r in self.rows])

    def test_failed_port_release_prevents_completion(self):
        self.port.side_effect = [None, None, series.Stop("loopback_unavailable")]
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1]["reason"], "loopback_unavailable")
        self.assertNotIn("end", [r["event"] for r in self.rows])

    def test_untrusted_clock_during_a_read_is_not_a_state_failure(self):
        self.read.side_effect = Reject("TIME_UNTRUSTED")
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.stages[-1]["reason"], "TIME_UNTRUSTED")
        self.child.terminate.assert_called_once()
        self.assertFalse(self.start.call_args.args[-1].exists())
        self.assertEqual(self.rows[-1]["event"], "probe")


class Arguments(unittest.TestCase):
    def test_pinned_invocation_and_rehash(self):
        binary = Path(__file__).resolve()
        home = binary.parent
        digest = sha256(binary.read_bytes()).hexdigest()
        config = series.launch.references()[0]["helios"]
        with patch.object(subprocess, "Popen") as start:
            with self.assertRaisesRegex(series.Stop, "binary_changed"):
                series.start(binary, "0"*64, config, ROOT, home)
            start.assert_not_called()
            series.start(binary, digest, config, ROOT, home)
            start.assert_called_once_with(
                [str(binary), "ethereum", "--network", "sepolia", "--checkpoint", ROOT,
                 "--strict-checkpoint-age", "--rpc-bind-ip", "127.0.0.1", "--rpc-port", "8545",
                 "--execution-rpc", config["execution_rpc"], "--consensus-rpc", config["consensus_rpc"],
                 "--data-dir", str(home/"data")], cwd=home, env={"HOME": str(home)},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
