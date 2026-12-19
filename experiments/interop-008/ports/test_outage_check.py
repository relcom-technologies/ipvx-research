"""Test real interruptions and synthetic omissions from earlier complete traces."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import check_frames
import check_links
import check_outage
from fixture import PACKET, PCAP


HERE = Path(__file__).resolve().parent
FULL = HERE/"ethernet"


def packets(raw):
    pos = len(PCAP)
    while pos < len(raw):
        size = PACKET.unpack_from(raw, pos)[2]
        end = pos+PACKET.size+size
        yield raw[pos:end]
        pos = end


class RecordedOutage(unittest.TestCase):
    def test_interruption_and_boundary_profiles_are_distinct(self):
        self.assertEqual(check_outage.check_links(HERE/"outage"), (1190, 1_446_662))
        with self.assertRaises(ValueError):
            check_outage.check_links(FULL)
        with self.assertRaises(ValueError):
            check_links.check(HERE/"outage")


class OutageCheck(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads((FULL/"results.json").read_bytes())
        self.links = json.loads((FULL/"links.json").read_bytes())
        self.links["schema"] = "INTEROP-008/outage/1"
        self.files = {"attempts.jsonl": (FULL/"attempts.jsonl").read_bytes()}
        self.samples = []
        # The target group follows 25 complete groups for prefix7 and 37 for final.
        cuts = [(25, 4), (37, 3), (25, 3), (37, 4)]
        for row, trial, (group, hops) in zip(self.rows, self.links["trials"], cuts, strict=True):
            name = f'{row["sender"]}-{row["fault"]}.pcap'
            records = list(packets((FULL/name).read_bytes()))
            cut, resume = group*7+hops, (group+1)*7
            self.samples.append((records, cut, resume))
            held = records[cut-1][PACKET.size:]
            self.assertEqual(held[5], 7)
            row["outage"] = dict(node=7, signal=9, side=held[18]-1, ingress_hop=held[19],
                                 offset=int.from_bytes(held[62:70], "big"),
                                 input_sha256=sha256(held).hexdigest())
            raw = self.files[name] = PCAP+b"".join(records[:cut]+records[resume:])
            row["trace"]["pcap_sha256"] = trial["pcap_sha256"] = sha256(raw).hexdigest()
            for item in records[cut:resume]:
                frame = item[PACKET.size:]
                a, b = frame[11], frame[5]
                for dev, i in ((f"r{a}p{b}", 0), (f"r{b}p{a}", 2)):
                    trial["link_deltas"][dev][i] -= 1
                    trial["link_deltas"][dev][i+1] -= len(frame)
                row["trace"]["edges"] -= 1
                row["trace"]["octets"] -= len(frame)
                for totals in (self.links, trial):
                    totals["frames"] -= 1
                    totals["octets"] -= len(frame)
        self.files["results.json"] = json.dumps(self.rows).encode()
        self.files["links.json"] = json.dumps(self.links).encode()

        def read(path, mode):
            self.assertEqual(mode, "rb")
            return BytesIO(self.files[path.name])

        self.enterContext(patch.object(Path, "open", read))

    def test_planned_interruption(self):
        metrics = self.files.pop("links.json")
        self.assertEqual(check_outage.check(HERE), 1_190)
        self.files["links.json"] = metrics
        self.assertEqual(check_outage.check_links(HERE), (1_190, 1_446_662))
        with self.assertRaises(ValueError):
            check_frames.check(HERE)
        with self.assertRaises(ValueError):
            check_links.check(HERE)

    def test_exact_stop_and_authentication(self):
        for row, (records, cut, resume) in zip(self.rows, self.samples, strict=True):
            args = row["sender"], row["fault"], bytes.fromhex(row["label"])
            for end in (cut-1, cut+1, resume):
                raw = PCAP+b"".join(records[:end]+records[resume:])
                with self.subTest(case=args[:2], end=end), self.assertRaises(ValueError):
                    check_outage.audit(raw, *args)
            # Omit the same number of frames but from the preceding group.
            other = PCAP+b"".join(records[:cut-7]+records[resume-7:])
            with self.assertRaises(ValueError):
                check_outage.audit(other, *args)
            bad = bytearray(records[cut-1])
            bad[-1] ^= 1
            changed = PCAP+b"".join(records[:cut-1]+[bad]+records[resume:])
            with self.assertRaisesRegex(ValueError, "link authenticator"):
                check_outage.audit(changed, *args)

    def test_ingress_report(self):
        for key, value in (("node", 13), ("signal", 15), ("side", False), ("offset", 40961),
                           ("input_sha256", self.rows[1]["outage"]["input_sha256"]),
                           ("ingress_hop", 3.0), ("extra", True)):
            rows = deepcopy(self.rows)
            rows[0]["outage"][key] = value
            self.files["results.json"] = json.dumps(rows).encode()
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_outage.check(HERE)
        del rows[0]["outage"]
        self.files["results.json"] = json.dumps(rows).encode()
        with self.assertRaises(ValueError):
            check_outage.check(HERE)

    def test_schema_journal_and_counter_checks(self):
        self.files["links.json"] = json.dumps({**self.links, "schema": "INTEROP-008/veth/1"}).encode()
        with self.assertRaisesRegex(ValueError, "link schema"):
            check_outage.check_links(HERE)
        self.links["trials"][0]["link_deltas"]["r7p4"][0] += 1
        self.files["links.json"] = json.dumps(self.links).encode()
        with self.assertRaisesRegex(ValueError, "r7p4"):
            check_outage.check_links(HERE)
        self.files["attempts.jsonl"] = b""
        with self.assertRaisesRegex(ValueError, "attempt count"):
            check_outage.check_links(HERE)
