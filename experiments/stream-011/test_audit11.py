"""Recheck all receiver trials and reject inconsistent observations."""
from copy import deepcopy
import hmac
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import audit11 as verifier


EVIDENCE = Path(__file__).resolve().parent/"evidence"
EXPECTED = {"retry": (36, 6, "retry"), "quiet": (34, 5, "limit"),
            "grant": (34, 5, "grant"), "partial": (35, 5, "grant")}


class ReceiverEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError))

    def test_matrix(self):
        names = {f"{peer}-{case}.json" for peer in ("go", "python") for case in EXPECTED}
        self.assertEqual({p.name for p in EVIDENCE.glob("*.json")}, names)
        labels, counts = set(), []
        for name in sorted(names):
            with self.subTest(name=name):
                row = verifier.read(EVIDENCE/name)
                result = verifier.audit(row)
                self.assertEqual(name, f"{result['receiver']}-{result['case']}.json")
                labels.add(row["label"])
                case = result["case"]
                counts.append((result["data_frames"], result["ack_frames"]))
                self.assertEqual((*counts[-1], result["reason"]), EXPECTED[case])
                self.assertEqual(result["partial"], case == "partial")
                a, end = result["anchor_us"], result["closed_us"]
                expected = {"grant": 4_000_000, "partial": 6_700_000}.get(case, a+7_000_000)
                self.assertEqual(result["cutoff_us"], expected)
                if case == "retry":
                    self.assertTrue(a+6_000_000 < end < expected)
                    self.assertEqual(result["recovery_us"], end-a)
                else:
                    self.assertTrue(expected <= end <= expected+150_000)
                    self.assertIsNone(result["recovery_us"])
        self.assertEqual(len(labels), 8)
        self.assertEqual(tuple(map(sum, zip(*counts))), (278, 42))

    def reject(self, case, mutate):
        row = verifier.read(EVIDENCE/f"go-{case}.json")
        mutate(row)
        with self.assertRaises(ValueError):
            verifier.audit(row)

    def test_frame_integrity(self):
        def damaged_ciphertext(row):
            # Repair the hop authenticator so AEAD validation must catch it.
            frame = row["events"][1][2]["frames"]
            raw = bytearray.fromhex(frame[0])
            raw[90] ^= 1
            paths, _ = verifier.fixtures("python", bytes.fromhex(row["label"]))
            raw[-32:] = hmac.digest(paths[0]["forward"][-1], raw[:-32], "sha256")
            frame[0] = raw.hex()

        def incorrect_digest(row):
            # A matching offset in a valid final ACK cannot replace the file digest.
            paths, keys = verifier.fixtures("python", bytes.fromhex(row["label"]))
            link = verifier.LastLink(paths[1], keys[1])
            row["events"][-3][2]["ack"] = link.ack.seal(43520, 40960, 43520, bytes(32)).hex()

        self.reject("grant", damaged_ciphertext)
        self.reject("retry", incorrect_digest)
        self.reject("retry", lambda r: r["events"][-3][2].update(ack=""))
        self.reject("quiet", lambda r: r.update(receiver="python"))
        self.reject("quiet", lambda r: r.update(sha256="00"*32))

    def test_file_boundaries(self):
        with TemporaryDirectory() as work:
            path = Path(work)/"trial.json"
            path.write_bytes(b'{"events":[{"at":4,"at":5}]}')
            with self.assertRaisesRegex(ValueError, "duplicate key"):
                verifier.read(path)
            path.write_bytes(b"{}"+b" "*(512*1024-1))
            with self.assertRaisesRegex(ValueError, "record size"):
                verifier.read(path)

    def test_fields_and_types(self):
        self.reject("quiet", lambda r: r.update(exit=False))
        self.reject("partial", lambda r: r.update(size=43520.0))
        self.reject("grant", lambda r: r["events"][1][2].update(lane=False))
        self.reject("retry", lambda r: r["events"][-3][2].update(matches=True))
        self.reject("retry", lambda r: r["events"][-2][2].update(partial=0))
        self.reject("retry", lambda r: r["events"][-1][2].update(done=1))
        self.reject("grant", lambda r: r["events"][1][2].update(now=1))
        self.reject("grant", lambda r: r["events"].append(deepcopy(r["events"][-1])))

    def test_order_and_deadlines(self):
        def early_dispatch(row):
            seen = next(t for kind, t, p in row["events"] if kind == "out" and p.get("op") == "sealed")
            row["events"][-6][1] = seen+6_200_000-1

        def moved_limit(row):
            sealed = next(p for kind, _, p in row["events"] if kind == "out" and p.get("op") == "sealed")
            sealed["limit"] += 1

        self.reject("retry", early_dispatch)
        self.reject("quiet", moved_limit)
        self.reject("grant", lambda r: r["events"][-2][2].update(at=3_999_999))
        self.reject("partial", lambda r: r["events"][-2][2].update(at=6_699_999))
        self.reject("quiet", lambda r: r["events"][-3][2].update(until=7_500_001))
        self.reject("quiet", lambda r: r.update(exit_us=r["events"][-1][1]+150_001))

    def test_later_reply_tightens_origin_bound(self):
        ledger = verifier.Ledger([["in", 500, {}], ["out", 510, {"at": 400}],
                                  ["in", 650, {}], ["out", 700, {"at": 675}]])
        ledger.take("in")
        ledger.reply(command=True)
        ledger.take("in")
        with self.assertRaisesRegex(ValueError, "reply before command"):
            ledger.reply(command=True)

    def test_partial_retry(self):
        self.reject("partial", lambda r: r["events"].pop(-3))
        self.reject("partial", lambda r: r["events"][-3].__setitem__(2, verifier.FRAGMENT+"\n"))
        self.reject("partial", lambda r: r["events"][-4][2].update(f=42240))
        self.reject("partial", lambda r: r["events"][-2][2].update(partial=False))
        self.reject("partial", lambda r: r["events"][-1].__setitem__(2, {"done": True}))
        self.reject("partial", lambda r: r.update(exit=0))
