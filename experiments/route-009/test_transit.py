"""Check package boundaries independently from the live transit job."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import unittest
from zipfile import ZipFile

from transit_kit import build
from transit_review import baseline


class TransitPackages(unittest.TestCase):
    def test_inventories(self):
        packages = build()
        self.assertEqual(packages, build())
        inventories = []
        for blob in packages:
            with ZipFile(BytesIO(blob)) as archive:
                files = set(archive.namelist()) - {"SHA256SUMS.txt"}
                self.assertEqual(archive.namelist(), sorted(files | {"SHA256SUMS.txt"}))
                expected = "".join(f"{sha256(archive.read(k)).hexdigest()}  {k}\n"
                                   for k in sorted(files)).encode()
                self.assertEqual(archive.read("SHA256SUMS.txt"), expected)
                inventories.append({Path(k).name for k in files})
        task, queue, reader = inventories
        self.assertEqual(task, {"START.md", "NOTES.md", "PORT.md", "parameters.json",
                                "registry.json", "wire-format.json", "checkpoint-example.json"})
        self.assertIn("transit_queue.py", queue)
        self.assertTrue({"transit_verify.py", "transit_review.py", "transit-first.json"} <= reader)
        self.assertTrue({"router_port.py", "transit_queue.py", "worker.py"}.isdisjoint(reader))
        self.assertTrue({"transit_review.py", "transit-first.json"}.isdisjoint(queue))
        self.assertTrue({"transit_workers.py", "transit_trial.py", "router.wasm", "worker.mjs"}
                        .isdisjoint(queue | reader))

    def test_series_coverage(self):
        first = baseline()
        kinds = ("wasm", "js", "go")
        self.assertEqual(set(first["evidence"]),
                         {f"{a}-{b}-{mode}" for a in kinds for b in kinds for mode in ("steady", "renew")})
        self.assertEqual(len(set(first["evidence"].values())), 18)
        steady, renew = (first["modes"][name] for name in ("steady", "renew"))
        self.assertEqual(steady["delivery"], renew["delivery"])
        self.assertNotEqual(steady["trace"], renew["trace"])
        self.assertEqual(renew["frames"] - steady["frames"], 4*48)
        self.assertEqual(renew["sessions"] - steady["sessions"], 48)
