"""Offline coverage, common device policy, and separation of the two-path kits."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

import checked_kit
import path_kit
from path_queue import wiring
from path_trial import KINDS, placement
from placement_source import positions
from placements import inventory

HERE = Path(__file__).resolve().parent


class PlacementTests(unittest.TestCase):
    def test_inventory(self):
        static = json.loads((HERE/"placements.json").read_bytes())
        with ZipFile(BytesIO(path_kit.task())) as z:
            self.assertEqual(inventory(z.read("registry.json")), static)
        expected = {(i, j+6) for i, j in product(range(6), repeat=2)}
        self.assertEqual(set(map(tuple, static["disjoint_route_indices"])), expected)
        for i, j in expected:
            left, right = (static["routes"][k]["path"] for k in (i, j))
            self.assertEqual(set(left) & set(right), {1, 2})
            ports = wiring(i, j-6)
            self.assertEqual(list(ports), left[3:5]+right[3:5])
            for lane in (left, right):
                for pos in (3, 4):
                    self.assertEqual(ports[lane[pos]], (lane[pos-1], lane[pos+1]))

    def test_guest_binding(self):
        exercise, _ = checked_kit.build()
        with tempfile.TemporaryDirectory() as d:
            with ZipFile(BytesIO(exercise)) as z:
                z.extractall(d)
            table = positions(Path(d))
        static = json.loads((HERE/"placements.json").read_bytes())
        self.assertEqual(len(table), 24)
        for row in static["assignments"]:
            a, b, mask = table[row["node"]]
            self.assertEqual(row["ports"], [a, b])
            self.assertEqual(row["probes"], [n for k, n in enumerate((a, b)) if mask & (1 << k)])

    def test_rotations(self):
        pairs = Counter({p: 4 for p in product(KINDS, repeat=2)})
        for i, j in product(range(6), repeat=2):
            roles = [placement(i, j, r) for r in range(3)]
            for slot in zip(*roles, strict=True):
                self.assertEqual(set(slot), set(KINDS))
        for r in range(3):
            for start in (0, 2):
                assigned = Counter(tuple(placement(i, j, r)[start:start+2])
                                   for i, j in product(range(6), repeat=2))
                self.assertEqual(assigned, pairs)

    def test_artifacts(self):
        def read(blob):
            with ZipFile(BytesIO(blob)) as archive:
                files = sorted(n for n in archive.namelist() if n != "SHA256SUMS.txt")
                self.assertEqual(len(files), len(set(files)))
                manifest = "".join(f"{sha256(archive.read(k)).hexdigest()}  {k}\n" for k in files)
                self.assertEqual(manifest.encode("ascii"), archive.read("SHA256SUMS.txt"))
                return {Path(k).name for k in files}
        task = read(path_kit.task())
        self.assertEqual(task, {"START.md", "PORT.md", "NOTES.md", "checkpoint-example.json",
                                "registry.json", "parameters.json", "wire-format.json"})
        queue, reader = read(path_kit.package(True)), read(path_kit.package(False))
        self.assertTrue({"path_queue.py", "transit_queue.py", "retry.py"} <= queue)
        self.assertTrue({"path_review.py", "path_verify.py", "path-first.json"} <= reader)
        self.assertTrue({"transit_queue.py", "path_queue.py", "router_port.py"}.isdisjoint(reader))
        self.assertTrue({"path_review.py", "path-first.json"}.isdisjoint(queue))
        self.assertTrue({"path_trial.py", "transit_workers.py", "worker.mjs", "router.wasm"}
                        .isdisjoint(queue | reader))
