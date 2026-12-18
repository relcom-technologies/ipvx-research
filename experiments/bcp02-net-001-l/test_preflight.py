"""Audit the published read-only series and replay only its sampling schedule."""
import json
from types import SimpleNamespace
import unittest

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import hexdata
from bcp.state import Snapshot, StateView
from bcp.wire import Checkpoint
from cadence import audit
from reader import HERE, REG, WindowReader
from bcp.state import Attestation
from bcp.wire import Reject


FOLDER = HERE / "preflight"
TRACE = FOLDER / "windows.jsonl"


class RecordedSeries(unittest.TestCase):
    def test_artifacts(self):
        record = json.loads((FOLDER / "result.json").read_bytes())
        summary = audit(TRACE)
        self.assertEqual(summary.pop("trace_sha256"), record["trace_sha256"])
        self.assertEqual(summary, record["derived"])
        self.assertEqual(record["contracts"], json.loads((REG / "protocol.json").read_bytes())["contracts"])
        self.assertEqual(record["sepolia_transactions"], 0)
        self.assertEqual(record["net_001_l"], "NOT_RUN")
        self.assertEqual(record["beacon"]["slot"], record["beacon"]["epoch"] * 32)
        first = json.loads(TRACE.read_bytes().splitlines()[0])
        self.assertEqual(first["checkpoint"], record["beacon"]["root"])
        self.assertEqual(first["binary"], record["helios"]["binary_sha256"])

    def test_replay_actual_probe_times_in_proposed_reader(self):
        # No Ethereum proof claims. The observer already supplied the checked
        # headers. This replay only asks when WindowReader would consume them.
        rows = [json.loads(line) for line in TRACE.read_bytes().splitlines()]
        headers = [r for r in rows if r["event"] == "verified"]
        profile = hexdata(headers[0]["profile"])
        flags = Attestation(True, True, True, True, True, "finalized", False, False, True, True)
        consumed = []
        def read(selection, **kwargs):
            if len(consumed) == len(headers):
                raise Reject(rows[-1]["reason"])
            item = headers[len(consumed)]
            point = Checkpoint(item["block"], hexdata(item["block_hash"]),
                               hexdata(item["state_root"]), item["header_time"])
            snapshot = Snapshot(profile, point, {}, {}, {})
            consumed.append(point.number)
            return SimpleNamespace(view=StateView(snapshot, snapshot, flags))

        transport = SimpleNamespace(batch=lambda *args: [False if row["ready"] else {"busy": True}])
        adapter = SimpleNamespace(binding=SimpleNamespace(profile=profile), el=transport, read=read)
        reader = WindowReader(adapter, Selection(), wall=lambda: row["utc"],
                              monotonic=lambda: row["elapsed_ms"]/1000)
        previous = None
        for row in rows:
            if row["event"] != "probe":
                continue
            if row is rows[-2]:
                self.assertEqual(rows[-1]["event"], "stopped")
                with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
                    reader.poll(clock_trusted=True)
                with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
                    reader.current(clock_trusted=True)
                break
            new = reader.poll(clock_trusted=True)
            if new is not None:
                previous = new.latest.checkpoint
            if previous is not None:
                self.assertEqual(reader.current(clock_trusted=True).latest.checkpoint, previous)
        self.assertEqual(consumed, [r["block"] for r in headers])
