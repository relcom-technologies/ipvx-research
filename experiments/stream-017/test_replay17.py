"""Mutate private copies of the retained STREAM-017 series. Never start a worker."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
EVIDENCE = HERE/"evidence"


def flip(value):
    raw = bytearray.fromhex(value)
    raw[-1] ^= 1
    return raw.hex()


@unittest.skipUnless((HERE/"evidence").is_dir(), "STREAM-017 evidence is not present")
class Replay(unittest.TestCase):
    def checked_case(self, source, mode):
        import verify17

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copyfile(EVIDENCE/f"input-{source}", root/f"input-{source}")
        case = root/f"{source}-{mode}"
        shutil.copytree(EVIDENCE/case.name, case)
        # Fail on a bad baseline even if every altered copy would be rejected.
        verify17.read(root, source, mode)

        @contextmanager
        def tamper(reason, name="trial.json"):
            with self.subTest(case=case.name, change=reason):
                path = case/name
                original = path.read_bytes()
                value = json.loads(original) if name.endswith(".json") else bytearray(original)
                yield value
                if isinstance(value, bytearray):
                    changed = bytes(value)
                else:
                    self.assertNotEqual(value, json.loads(original))
                    changed = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()
                self.assertNotEqual(changed, original)
                try:
                    path.write_bytes(changed)
                    with self.assertRaises(ValueError):
                        verify17.read(root, source, mode)
                finally:
                    path.write_bytes(original)

        return case, tamper

    def test_deadlines_and_last_ack(self):
        case, tamper = self.checked_case(1, "before")
        with tamper("extended hard deadline") as row:
            row["hard_until"] += 1
        with tamper("extension beyond the ceiling") as row:
            grant, = (g for g in row["grants"] if g[0] == 6_000_000)
            grant[2] = row["hard_until"]+1
        with tamper("relay still live at expiry") as row:
            boundary, = (b for b in row["boundary"] if b[0] == row["hard_until"])
            boundary[2][-1] = True
        with tamper("successful ACK moved to the first excluded instant") as row:
            # Keep the command hash consistent with the new time and actual last hop.
            at = row["hard_until"]
            event = row["events"][-3]
            self.assertEqual(event[:3], ["tx", at-1, "ack"])
            frame = (case/"bulk.pcap").read_bytes()[-170:].hex()
            cmd = dict(op="ack", now=at, lane=1, frame=frame)
            raw = json.dumps(cmd, sort_keys=True, separators=(",", ":")).encode()
            event[1], event[3] = at, sha256(raw).hexdigest()

    def test_projections_and_captures(self):
        _, tamper = self.checked_case(2, "before")
        from registry17 import issue, state

        with tamper("valid signature on a younger opening checkpoint") as row:
            body = bytes.fromhex(row["base"])
            contexts = body[117:149], body[149:181]
            row["base"] = issue(state(2, "younger"), 2, contexts)
        with tamper("damaged withdrawal signature") as row:
            row["withheld"] = flip(row["withheld"])
        with tamper("primary ACK from a different opening") as row:
            row["lost"] = json.loads((EVIDENCE/"2-accept"/"trial.json").read_bytes())["lost"]
        for filename in ("control.pcap", "bulk.pcap"):
            with tamper("altered last ingress", filename) as raw:
                raw[-1] ^= 1

    def test_held_data_and_incomplete_receiver(self):
        _, tamper = self.checked_case(2, "data")
        with tamper("changed fourth relay candidate") as row:
            row["held"][1] = flip(row["held"][1])
        with tamper("released at expiry") as row:
            row["held"][2] = True
        with tamper("missing receiver refusal") as row:
            self.assertEqual(row["events"].pop()[:3], ["rx", row["hard_until"], "finish"])
        with tamper("partial retry reported as complete") as row:
            row["exits"]["rx"] = 0

    def test_oversized_grant_needs_all_eight_refusals(self):
        _, tamper = self.checked_case(1, "over")
        with tamper("missing grant refusal") as row:
            self.assertEqual(len(row["grants"][-1][3]), 8)
            row["grants"][-1][3].pop()
        with tamper("missing sender STOP") as row:
            self.assertEqual(row["events"].pop(-2)[:3], ["tx", 7_500_014, "grant"])


if __name__ == "__main__":
    unittest.main()
