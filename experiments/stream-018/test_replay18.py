"""Replay altered private copies of STREAM-018 evidence. No live workers."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
EVIDENCE = HERE/"evidence"
sys.path.insert(0, str(HERE))
HOLD, RELEASE, OBSERVE = 3, 4, 5


def flip(value):
    raw = bytearray.fromhex(value)
    raw[-1] ^= 1
    return raw.hex()


def commands(row, index, op, code=0):
    return [entry for entry in row["logs"] if entry[0] == index
            and bytes.fromhex(entry[2])[4] == op and bytes.fromhex(entry[3])[5] == code]


def fingerprint(cmd):
    return sha256(json.dumps(cmd, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@unittest.skipUnless(EVIDENCE.is_dir(), "STREAM-018 evidence is not present")
class Replay(unittest.TestCase):
    def checked_case(self, source, mode):
        import verify18

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copyfile(EVIDENCE/f"input-{source}", root/f"input-{source}")
        case = root/f"{source}-{mode}"
        shutil.copytree(EVIDENCE/case.name, case)
        # Require a good baseline in the same private directory as the mutations.
        self.assertIsInstance(verify18.read(root, source, mode), dict)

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
                        verify18.read(root, source, mode)
                finally:
                    path.write_bytes(original)

        return case, tamper

    def test_confirmed_frame_and_queue_binding(self):
        case, tamper = self.checked_case(1, "steady")
        final = (case/"bulk.pcap").read_bytes()[-170:].hex()
        with tamper("successful alternate ACK at the exclusive cutoff") as row:
            event = next(e for e in reversed(row["events"]) if e[0] == "tx" and e[2] == "ack")
            hard = row["hard_until"]
            cmd = dict(op="ack", now=hard-1, lane=1, frame=final)
            self.assertEqual(event[1:4], [hard-1, "ack", fingerprint(cmd)])
            event[1], event[3] = hard, fingerprint(dict(cmd, now=hard))
        with tamper("alternate ACK substituted for the dropped primary ACK") as row:
            row["lost"] = final
        with tamper("receiver file digest differs from the original") as row:
            row["file_sha256"] = flip(row["file_sha256"])
        with tamper("changed final ACK on the last hop", "bulk.pcap") as raw:
            raw[-1] ^= 1
        with tamper("consistent queue transcript for the wrong hop") as row:
            # Keep both requests and the returned token mutually consistent.
            wrong = commands(row, 2, HOLD)[0][2][-64:]
            hold = commands(row, 4, HOLD)[0]
            release = commands(row, 4, RELEASE)[0]
            self.assertNotEqual(hold[2][-64:], wrong)
            self.assertEqual(hold[2][-64:], release[2][-64:])
            self.assertEqual(hold[2][-64:], release[3][-64:])
            for entry, column in ((hold, 2), (release, 2), (release, 3)):
                entry[column] = entry[column][:-64]+wrong

    def test_local_clock_and_terminal_probe(self):
        _, tamper = self.checked_case(2, "fraction")
        with tamper("one participant moves its entire monotonic origin") as row:
            # All elapsed times and differences of offsets still agree.
            for entry in row["logs"]:
                if entry[0] == 4:
                    raw = bytearray.fromhex(entry[2])
                    raw[8:16] = (int.from_bytes(raw[8:16], "big")+1).to_bytes(8, "big")
                    entry[2] = raw.hex()
        with tamper("one more nanosecond available before release") as row:
            release, = commands(row, 4, RELEASE, 6)
            raw = bytearray.fromhex(release[2])
            raw[16:24] = (int.from_bytes(raw[16:24], "big")-1).to_bytes(8, "big")
            release[2] = raw.hex()
        with tamper("missing CLOSED observation after expiry") as row:
            closed, = commands(row, 4, OBSERVE, 8)
            row["logs"].remove(closed)

    def test_failed_mandatory_read(self):
        _, tamper = self.checked_case(1, "read-data")
        with tamper("required read reported as successful") as row:
            self.assertEqual(row["reads"][-1][:2], [4, 8_600_000])
            row["reads"][-1][2] = row["reads"][0][2]
        with tamper("other implementation credited for the decision") as row:
            refused, = commands(row, 4, RELEASE, 4)
            self.assertEqual(refused[1], "c")
            refused[1] = "go"
        with tamper("one compared chunk counted as a complete receiver retry") as row:
            row["exits"]["rx"] = 0
        with tamper("missing terminal receiver refusal") as row:
            finish, = (e for e in row["events"] if e[0] == "rx" and e[2] == "finish")
            row["events"].remove(finish)

    def test_revocation_on_ack_path(self):
        _, tamper = self.checked_case(2, "notice-ack")
        with tamper("altered signature on the delivered withdrawal") as row:
            row["withheld"] = flip(row["withheld"])
        with tamper("missing signed read at the ACK relay") as row:
            self.assertEqual(row["reads"].pop()[:2], [3, 8_600_000])
        with tamper("loss of service substituted for verified revocation") as row:
            refused, = commands(row, 3, RELEASE, 5)
            req, reply = map(bytearray.fromhex, refused[2:])
            self.assertEqual(req[5], 2)
            req[5], reply[5] = 1, 4
            refused[2:] = [req.hex(), reply.hex()]
        with tamper("changed signed refresh ingress", "control.pcap") as raw:
            raw[-1] ^= 1


if __name__ == "__main__":
    unittest.main()
