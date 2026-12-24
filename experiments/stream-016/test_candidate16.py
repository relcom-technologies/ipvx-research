"""Check the relay output against retained STREAM-015 C relay captures."""
from contextlib import ExitStack
import hmac
import json
from pathlib import Path
import sys
import unittest

from candidate import derive
from audit_bulk import PACKET, PCAP

STREAM15 = Path(__file__).resolve().parents[1]/"stream-015"
sys.path.insert(0, str(STREAM15))
import verify15
import audit_delivery
import sites


def samples(source):
    root = STREAM15/"evidence"
    case = root/f"{source}-pass"
    payload = (root/f"input-{source}").read_bytes()
    with ExitStack() as stack:
        lanes, _, _ = verify15.opening(case, source, payload, stack)
        paths, ends = sites.material(lanes)
    raw = (case/"bulk.pcap").read_bytes()
    row = json.loads((case/"trial.json").read_bytes())
    audit_delivery.verify(row, raw, paths, ends, payload)
    pos, frames = len(PCAP), []
    while pos < len(raw):
        size = PACKET.unpack_from(raw, pos)[2]
        pos += PACKET.size
        frames.append(raw[pos:pos+size])
        pos += size
    # The final three seven-link groups are the two repeated chunks and digest ACK.
    return paths, [frames[i:i+7] for i in range(len(frames)-21, len(frames), 7)]


class CandidateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {source: samples(source) for source in (1, 2)}

    def test_exact_fifth_ingress(self):
        for source, (paths, groups) in self.cases.items():
            for i, group in enumerate(groups):
                with self.subTest(source=source, group=i):
                    output = derive(paths, "data" if i < 2 else "ack", group[3])
                    self.assertIs(type(output), bytes)
                    self.assertEqual(output, group[4])

    def test_wrong_path_direction_and_hop(self):
        paths, (first, _, ack) = self.cases[1]
        for hold, frame in (("data", first[3]), ("ack", ack[3])):
            with self.assertRaises(ValueError):
                derive(self.cases[2][0], hold, frame)
            for wrong in ("request", "answer", "ack" if hold == "data" else "data"):
                with self.assertRaises(ValueError):
                    derive(paths, wrong, frame)
        for group, hold in ((first, "data"), (ack, "ack")):
            for i in (2, 4):
                with self.assertRaises(ValueError):
                    derive(paths, hold, group[i])

    def test_damaged_frame(self):
        paths, (first, _, ack) = self.cases[2]
        for hold, frame in (("data", first[3]), ("ack", ack[3])):
            for bad in (frame[:-1], frame+b"\0", bytearray(frame)):
                with self.assertRaises(ValueError):
                    derive(paths, hold, bad)
            for i in (78, -1):
                bad = bytearray(frame)
                bad[i] ^= 1
                with self.assertRaisesRegex(ValueError, "ingress MAC"):
                    derive(paths, hold, bytes(bad))

    def test_authenticated_wrong_header(self):
        paths, (first, _, ack) = self.cases[1]
        for hold, frame, side in (("data", first[3], "forward"), ("ack", ack[3], "reverse")):
            for offset in (5, 11, 12, 14, 18, 19, 21, 22, 61, 69, 77):
                with self.subTest(hold=hold, offset=offset):
                    body = bytearray(frame[:-32])
                    body[offset] ^= 1
                    mac = hmac.digest(paths[1][side][3], body, "sha256")
                    with self.assertRaises(ValueError):
                        derive(paths, hold, bytes(body)+mac)


if __name__ == "__main__":
    unittest.main()
