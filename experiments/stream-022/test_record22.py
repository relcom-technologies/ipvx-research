"""Check the published application offsets against the router and both waits."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify22 as v
from verify21 import LARGE, PLAN, FILES, unpack


class Record(unittest.TestCase):
    def test_waits_and_delivery(self):
        evidence = v.HERE/"evidence"
        observed = v.document((evidence/"observed.json").read_bytes())["trials"]
        cases = [(src, total, mode) for total, mode in PLAN for src in (1, 2)]
        for (src, total, mode), result in zip(cases, observed, strict=True):
            with self.subTest(src=src, total=total, mode=mode), tempfile.TemporaryDirectory() as d:
                case = Path(d)
                unpack(evidence/f"{src}-{total}-{mode}.tar.xz", case, limits=FILES)
                load = lambda name: v.document((case/(name+".json")).read_bytes())
                event = load("control")["outage"]
                router = load("bcp-7")["events"]
                sender = load(f"node-{src}")
                receiver = load(f"node-{3-src}")
                self.assertEqual(sender["digest"], receiver["digest"])
                self.assertEqual(receiver["digest"], result["sha256"])
                if mode == "control":
                    self.assertIsNone(event)
                    self.assertEqual(result["unmatched"], 0)
                    self.assertEqual(router[-1][1], "stopped")
                    continue
                self.assertEqual(router[-1][1], "held")
                self.assertLessEqual(router[-1][0], event["signal_us"])
                self.assertEqual([event[k+"_exit"] for k in ("leader", "worker")], [-9, -9])
                self.assertLess(event["worker_us"], sender["events"]["retry"])
                repeat = next(g for g in sender["groups"] if g[0] == 1)
                self.assertEqual(repeat[5]-event["worker_us"], result["wait_to_ack_us"])
                self.assertEqual(repeat[6]-sender["events"]["attempt"], result["retry_complete_us"])
                self.assertGreaterEqual(result["unmatched"], 2*result["post_stop_rounds"])
                expiry = max(e[4] for n in (1, 2, 3, 4, 7, 13, 19, 22)
                             for e in load(f"bcp-{n}")["events"] if e[1] == "grant" and e[3] == 0)
                late = [g for g in sender["groups"] if g[3] >= expiry]
                self.assertEqual(bool(late), total == LARGE)
                self.assertEqual(len(late), result["groups_after_primary_expiry"])
                self.assertEqual(total-late[0][1] if late else 0, result["bytes_after_primary_expiry"])
                self.assertTrue(all(g[0] == 1 and g[6] >= g[3] for g in late))


if __name__ == "__main__":
    unittest.main()
