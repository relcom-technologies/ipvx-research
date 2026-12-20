"""Reproduce the export and check the opening-to-file handoff from its public inputs."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import portable
import opening
from bcp.core import HPKE
from bcp.wire import decode_ethernet, hpke_info
from capture_reader import HEADER
from layout import binding
from probe import decode
from topology import PROFILE, encrypt


def unseal(frame):
    fields = frame.fields
    return HPKE.decrypt(fields["enc"]+fields["ciphertext"], encrypt(fields["destination"]),
                        info=hpke_info(frame))


def received(row, lanes, raw):
    # The receiver observes only the final hop of DATA. Lane 1 starts at
    # the interrupted batch, including when intermediate batches are absent.
    index = next(i for i, lane in enumerate(lanes) if lane["context"] == raw[22:54])
    lane = lanes[index]
    nodes, manifest = lane["nodes"], lane["manifest"]
    total = manifest.total
    cut = (total-1)//10240*10240 if row["mode"] == "final" else total//20480*10240
    seq = 1 + (int.from_bytes(raw[62:70], "big") - (cut if index else 0))//1280
    return decode(raw, path=nodes, key=binding(lanes, index, *nodes[-2:]),
                  secret=manifest.data, context=lane["context"], total=total,
                  kind=1, hop=6, sequence=seq)


class PortableInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = (HERE/"evidence"/"inputs.json").read_bytes()
        cls.trials = json.loads(data)["trials"]

    def test_exact_verified_export(self):
        with patch("socket.socket", side_effect=AssertionError):
            self.assertEqual(portable.encode(), (HERE/"evidence"/"inputs.json").read_bytes())
        with patch.object(portable.audit7, "verify", side_effect=ValueError("invalid trial")):
            with self.assertRaisesRegex(ValueError, "invalid trial"):
                portable.encode()

    def openings(self, row):
        # audit7 verifies the full captures on export. Here use just the
        # packaged PCAP to recover the two request/receipt pairs.
        pcap = (HERE/"evidence"/row["capture"]).read_bytes()
        self.assertEqual(sha256(pcap).hexdigest(), row["sha256"])
        self.assertTrue(pcap.startswith(HEADER))
        frames = []
        pos = len(HEADER)
        while pos < len(pcap):
            _, _, size, original = unpack_from("<IIII", pcap, pos)
            self.assertEqual(size, original)
            pos += 16
            frames.append(decode_ethernet(pcap[pos:pos+size], PROFILE)[2])
            pos += size
        self.assertEqual(pos, len(pcap))
        self.assertEqual(len(frames), 320+14*len(row["renewals"]))
        requests = tuple(frames[start:start+7] for start in (292, 306))
        opens = tuple(unseal(group[-1]) for group in requests)
        receipts = tuple(unseal(frames[i]) for i in (305, 319))
        contexts = tuple(sha256(group[0].fields["immutable"]).digest() for group in requests)
        with self.assertRaisesRegex(ValueError, "IXO3 receipt"):
            opening.validate(row["source"], opens, contexts[::-1], receipts)
        manifests = opening.validate(row["source"], opens, contexts, receipts)
        self.assertEqual(manifests[0].total, row["total"])
        return [dict(nodes=group[0].fields["path"], context=context, manifest=manifest,
                     sessions=[frame.fields["session"] for frame in group])
                for group, context, manifest in zip(requests, contexts, manifests, strict=True)]

    def test_public_receiver_samples(self):
        self.assertEqual(len(self.trials), 6)
        for row in self.trials:
            with self.subTest(case=row["capture"]):
                lanes = self.openings(row)
                parts = {}
                repeated = 0
                for sample in row["samples"][str(3-row["source"])]:
                    record = received(row, lanes, b64decode(sample["raw"], validate=True))
                    offset, data = record["offset"], record["plain"]
                    if offset in parts:
                        self.assertEqual(data, parts[offset])
                        repeated += len(data)
                    else:
                        parts[offset] = data
                self.assertEqual(repeated, 1 if row["mode"] == "final" else 8960)
                if row["total"] == 40961:
                    self.assertEqual(list(parts), list(range(0, 40961, 1280)))
                    data = b"".join(parts.values())
                    self.assertEqual(len(data), 40961)
                    self.assertEqual(sha256(data).digest(), lanes[0]["manifest"].digest)
                else:
                    self.assertEqual(sum(map(len, parts.values())), 33280)
                    self.assertEqual({offset//10240*10240 for offset in parts},
                                     {0, 499988480, 499998720, 999997440})

    def test_mixed_captures(self):
        first, other = self.trials[0], self.trials[2]
        self.assertEqual(first["source"], other["source"])
        raw = b64decode(other["samples"]["2"][0]["raw"], validate=True)
        lanes = self.openings(first)
        # Even with the correct primary context substituted, the session
        # binding must reject the first DATA from another short transfer.
        swapped = raw[:22]+lanes[0]["context"]+raw[54:]
        with self.assertRaisesRegex(ValueError, "link HMAC"):
            received(first, lanes, swapped)
