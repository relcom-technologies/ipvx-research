"""Compare both preserved kit submissions with the lab's own offline replay."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
TRIAL = HERE/"trial"
sys.path.insert(0, str(HERE))
import audit7
from objects import checksum_for


class KitTrial(unittest.TestCase):
    def test_first_files(self):
        names = set()
        for line in (TRIAL/"first.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(Path(name).name, name)
            self.assertNotIn(name, names)
            names.add(name)
            self.assertEqual(sha256((TRIAL/name).read_bytes()).hexdigest(), digest)
        self.assertEqual(names, {"receive.py", "receive-first.json", "timing.py", "timing-first.json"})

    def test_replay_from_data_only(self):
        with TemporaryDirectory() as work:
            folder = Path(work)
            kit = folder/"inputs.zip"
            index = HERE/"evidence"/"inputs.json"
            fixture = HERE.parent/"route-003"/"evidence"/"inputs.json"
            captures = sorted((HERE/"evidence").glob("*/control.pcap"))
            self.assertEqual(len(captures), 6)
            with ZipFile(kit, "x") as archive:
                for path in [index, fixture, *captures]:
                    archive.write(path, path.relative_to(HERE.parents[1]))
            for name in ("receive", "timing"):
                with self.subTest(script=name):
                    out = folder/("reply.json" if name == "receive" else "first.json")
                    cmd = [sys.executable, "-I", "-B", str(TRIAL/(name+".py")), str(kit)]
                    if name == "receive":
                        cmd.append(str(out))
                    subprocess.run(cmd, check=True, timeout=30, cwd=folder, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL)
                    self.assertEqual(out.read_bytes(), (TRIAL/(name+"-first.json")).read_bytes())

    def test_first_submissions_against_records(self):
        receiver, observer = [json.loads((TRIAL/(name+"-first.json")).read_bytes())["trials"]
                              for name in ("receive", "timing")]
        self.assertEqual(len(receiver), 6)
        for args, rx, obs in zip(audit7.PLAN, receiver, observer, strict=True):
            source, total, mode = args
            label = f"{'ab'[source-1]}-{total}-{mode}"
            case = HERE/"evidence"/label
            with self.subTest(trial=label):
                result = audit7.verify(case, *args)
                self.assertEqual(rx["capture"], label+"/control.pcap")
                self.assertEqual(obs["trial"], label)
                self.assertEqual(rx["result"], "match")
                self.assertEqual(obs["differences"], [])
                self.assertEqual((rx["openings"], rx["receipt_phases"]), (2, [1, 2]))
                for key, r, o in (("control_frames", "control_frames", "control"),
                                  ("samples", "sampled_frames", "samples"),
                                  ("first", "interrupted", "interrupted_at"),
                                  ("receipt_us", "recovery_us", "recovery_us"),
                                  ("wait_us", "retry_wait_us", "retry_after_us"),
                                  ("direct_bytes", "distinct_bytes", "distinct_bytes"),
                                  ("compared_bytes", "duplicate_bytes_compared", "overlap_bytes")):
                    self.assertEqual((rx[r], obs[o]), (result[key], result[key]), key)
                control = json.loads((case/"control.json").read_bytes())
                grants = [[[g["end_us"], g["start_us"]+4_500_000] for g in control["renewals"]
                           if g["index"] == lane] for lane in (0, 1)]
                self.assertEqual(rx["grants_us"], grants)
                self.assertEqual(obs["grants_us"], grants)
                short = total == 40961
                ranges = [[0, 40961]] if short else [
                    [0, 10240], [499988480, 500008960], [999997440, 1000000000]]
                self.assertEqual(rx["ranges_half_open"], ranges)
                self.assertEqual(obs["receiver_ranges"], ranges)
                self.assertEqual(rx["opening_sha256"], checksum_for(total).hex())
                if short:
                    self.assertEqual(rx["reconstructed_sha256"], rx["opening_sha256"])
                else:
                    self.assertNotIn("reconstructed_sha256", rx)
