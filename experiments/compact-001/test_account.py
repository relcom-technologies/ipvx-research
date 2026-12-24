"""Equal-input comparison with full STACK-007 public verification."""
import json
from pathlib import Path
import tempfile
import unittest

from account import account, BASE, HERE


class Accounting(unittest.TestCase):
    def test_short_traces(self):
        rows = json.loads((HERE/"window.json").read_bytes())
        paths = {p.name:p for p in BASE.iterdir() if p.is_dir()}
        self.assertEqual(len(paths), 20)
        self.assertEqual(rows.keys(), paths.keys())
        for name,path in paths.items():
            with self.subTest(case=name):
                row = rows[name]
                if name.endswith("-8193"):
                    self.assertEqual(account(path),row)
                else:
                    self.assertEqual((row["contexts"],row["encoded"],row["estimate"]), (12,31256,16538058))
                    report = json.loads((path/"report.json").read_bytes())
                    self.assertEqual(report["pcap_sha256"], row["pcap_sha256"])
                    self.assertEqual(report["ethernet_octets"],row["observed"])
                self.assertEqual(row["observed"]-row["estimate"],600*row["encoded"])
                self.assertEqual(sum(row["octets"].values()),row["estimate"])
                self.assertEqual(row["octets"]["denied"],0 if "withdraw" in name else 962)

    def test_no_accounting_from_wrong_capture(self):
        a,b = (BASE/f"{n}-r-silent-refresh-8193" for n in "ab")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for name in ("report.json","boot.pcap","transfer.pcap"):
                source = b if name == "transfer.pcap" else a
                (folder/name).write_bytes((source/name).read_bytes())
            with self.assertRaisesRegex(ValueError,"data capture"):
                account(folder)
