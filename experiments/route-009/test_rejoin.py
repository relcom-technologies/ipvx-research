"""Contract and coverage checks for the rejoin queue and evidence reader."""
from collections import Counter
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import rejoin_kit
from rejoin_queue import Relaunch, port
from rejoin_series import cases, costs, label, series
from path_trial import placement, wiring


class RecoveryTests(unittest.TestCase):
    def test_positions(self):
        stops, devices = Counter(), Counter()
        for r in range(3):
            for i, j, mode, when in cases():
                ports = wiring(i, j)
                assignment = dict(zip(ports, placement(i, j, r), strict=True))
                devices.update(assignment.items())
                src = 1+(i+j) % 2
                recipient = list(ports)[int((src == 1) == (mode == "data"))]
                stops[recipient, assignment[recipient], src, when] += 1
        self.assertEqual((len(devices), set(devices.values())), (72, {8}))
        self.assertEqual((len(stops), set(stops.values())), (144, {1}))
        self.assertEqual(len({n for n, *_ in stops}), 12)

    def test_counts(self):
        self.assertEqual(costs("data"), (352108, 1514))
        self.assertEqual(costs("receipt"), (362554, 1476))

    def test_task_separation(self):
        def read(blob):
            with ZipFile(BytesIO(blob)) as z:
                self.assertIsNone(z.testzip())
                return {Path(name).name for name in z.namelist()}

        self.assertEqual(read(rejoin_kit.task()), {"START.md", "PATHS.md", "PORT.md", "NOTES.md",
                         "checkpoint-example.json", "registry.json", "wire-format.json",
                         "parameters.json", "SHA256SUMS.txt"})
        queue, review = read(rejoin_kit.package(True)), read(rejoin_kit.package(False))
        self.assertTrue({"fresh_return.py", "rejoin_queue.py", "retry.py"} <= queue)
        self.assertTrue({"rejoin_review.py", "rejoin_series.py"} <= review)
        self.assertTrue({"fresh_return.py", "rejoin_queue.py", "router_port.py"}.isdisjoint(review))
        self.assertTrue({"rejoin_review.py", "rejoin_series.py"}.isdisjoint(queue))
        for files in (queue, review):
            self.assertTrue(all(not name.endswith((".json", ".wasm", ".mjs", ".go")) for name in files))

    def test_supplier_inventory(self):
        self.assertEqual(len({label(None, *args) for args in cases()}), 48)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "inventory"):
                series(Path(d), project=False)

    def test_readiness(self):
        # The controller sees post-event probe sets. One short return
        # can only finish the port on which it arrived.
        link = object.__new__(Relaunch)
        link.ready, link.installed = {7: True}, {7: {4, 13}}

        def sample(probes):
            return port.canonical(dict(Ready=not probes, Probes=probes, Disposition="", Code="", Frames=[]))

        with patch.object(port, "send_value"), patch.object(port, "line", side_effect=[
                sample([4, 13]), sample([4, 13]), sample([13]), sample([])]):
            link.boot_again(7, 5_375_000)
            self.assertFalse(link.ready[7])
            for peer, kind in ((4, 2), (4, 4), (13, 4)):
                link.call(7, 5_775_100, peer, bytes(20)+bytes([kind]))
                self.assertEqual(link.ready[7], peer == 13)
            self.assertIsNone(link.recovering)
