"""Exercise the actual driver configuration boundary without spawning workers."""
from pathlib import Path
import sys
import unittest

from objects import SEED, checksum_for, configure

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-002"))
import drive
from topology import path


class RoleTests(unittest.TestCase):
    def test_worker_inputs(self):
        for source in (1, 2):
            ports = dict(zip(drive.assigned(source), range(10, 38), strict=True))
            lanes = [
                dict(nodes=path(base, 0, source), context=bytes([base])*32,
                     sessions=[bytes([base+i])*16 for i in range(7)],
                     data=bytes([base+1])*32, ack=bytes([base+2])*32)
                for base in (3, 23)
            ]
            for node in sorted({p[0] for p in ports}):
                with self.subTest(source=source, node=node):
                    cfg, fds = drive.configuration(node, source, lanes, ports,
                                                   40961, checksum_for(40961), 123)
                    command = drive.worker(node, cfg, "prefix7")
                    self.assertEqual(len(fds), 2)
                    self.assertEqual("endpoint.py" in command[-1], node == 2)
                    self.assertEqual(cfg.get("Profile"), "STREAM-003" if node == 1 else None)
                    configure(cfg)
                    self.assertEqual(cfg["Profile"], "STREAM-007")
                    self.assertEqual("Fault" in cfg, node == 7)
                    self.assertEqual("Seed" in cfg, node == source)
                    if node == source:
                        self.assertEqual(cfg["Seed"], SEED.hex())
                    self.assertEqual("Hash" in cfg, node <= 2)
                    for entry in cfg["Lanes"]:
                        for key in ("Data", "Ack"):
                            self.assertEqual(key in entry, node <= 2)

    def test_exact_fixtures(self):
        for total in (True, 40961.0, 0, 40962, 1_000_000_001):
            with self.assertRaises(ValueError):
                checksum_for(total)
