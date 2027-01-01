"""Cross-check the redacted observation, both reports and portal links."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class UsbObservation(unittest.TestCase):
    def test_direct_exchange(self):
        record = json.loads((ROOT / "data/node-004-usb.json").read_text())
        self.assertEqual(record["topology"]["routers"], 0)
        control = record["diagnostics"]["without_ip"]
        for field in ("ipv4", "ipv6", "arp"):
            self.assertEqual(control[field], [0, 0])
        self.assertEqual(control["probes_received"], [80, 80])
        self.assertEqual(control["interface_rx_delta"], [80, 79])
        self.assertEqual(record["evidence"]["paired_raw_captures"], "not compared")
        frames = record["exchange"]["frames_on_mac_1"]
        self.assertEqual([f["kind"] for f in frames],
                         "HELLO CHALLENGE CONFIRM ROUTE DATA RECEIPT DATA RECEIPT".split())
        self.assertEqual([f["from_mac"] for f in frames], [2, 1, 2, 1, 2, 1, 1, 2])
        for name in ("node-004-usb", "node-004-usb-ru"):
            report = (ROOT / "docs" / (name + ".md")).read_text()
            for f in frames:
                self.assertEqual(f["from_mac"] + f["to_mac"], 3)
                self.assertIn("| {offset_us} | Mac {from_mac} | Mac {to_mac} | "
                              "{kind} | {octets} |".format(**f), report)

    def test_local_links(self):
        for suffix in ("", ".en", ".de", ".es"):
            for name in ("index", "developers", "reproduce", "history", "rfcs"):
                page = (ROOT / f"{name}{suffix}.html").read_text()
                self.assertIn(f'href="experiments{suffix}.html#node-004-usb"', page)
            trial = (ROOT / f"experiments{suffix}.html").read_text()
            self.assertEqual(trial.count('id="node-004-usb"'), 1)
            self.assertIn("data/node-004-usb.json", trial)
            self.assertIn(f'href="history{suffix}.html#series-762"', trial)
