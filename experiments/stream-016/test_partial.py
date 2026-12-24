"""Generate truncated retry captures and endpoint logs in memory."""
from copy import deepcopy
import unittest

from partial import verify
from audit_bulk import ACK, DATA, EXTENDED, PACKET, PCAP, TOTAL
from audit_time import SLACK
from test_delivery import synthetic
from test_verify14 import frames


def records(raw):
    pos = len(PCAP)
    while pos < len(raw):
        sec, us, size, _ = PACKET.unpack_from(raw, pos)
        pos += PACKET.size
        yield [sec*1_000_000+us, raw[pos:pos+size]]
        pos += size


def pcap(items):
    return PCAP+b"".join(PACKET.pack(*divmod(at, 1_000_000), len(wire), len(wire))+wire
                         for at, wire in items)


def trial(hold, *, source=1, mode="data", **options):
    row, raw, *inputs = synthetic("pass", source=source, **options)
    row.update(hold=hold, mode=mode)
    row["timing"]["events"][-1] = dict(op="unconfirmed", lane=1, first=40_960,
                                      at=EXTENDED, seen=EXTENDED+5)
    row["timing"]["finished"] = EXTENDED+10
    items = list(records(raw))
    if hold == "data":
        items = items[:270]+items[273:277]
        row["receiver"][36:] = [
            [None, EXTENDED+15, dict(op="closed", at=EXTENDED, reason="grant", partial=False)],
            [None, EXTENDED+25, dict(done=True)],
        ]
        row["exit_us"] = EXTENDED+35
    else:
        items = items[:-3]
    return row, pcap(items), *inputs


class Partial(unittest.TestCase):
    def test_refused_ingress_and_counts(self):
        for source in (1, 2):
            for hold in ("data", "ack"):
                for mode in (("data", "ack", "keep") if hold == "data" else ("data", "ack")):
                    with self.subTest(source=source, hold=hold, mode=mode):
                        row, raw, paths, ends, payload = trial(hold, source=source, mode=mode)
                        original = deepcopy(paths)
                        result = verify(row, raw, paths, ends, payload)
                        self.assertEqual(paths, original)
                        items = list(records(raw))
                        indices = (269, 273) if hold == "data" else (283,)
                        cuts = [[items[i][0], items[i][1].hex()] for i in indices]
                        self.assertEqual(result, dict(edges=274 if hold == "data" else 284,
                            octets=352_692 if hold == "data" else 361_880, accepted_acks=4,
                            compared_bytes=0 if hold == "data" else 2560, wait_us=5_000_000,
                            cuts=cuts))

    def test_only_exact_prefixes(self):
        _, complete, *_ = synthetic("pass")
        for hold in ("data", "ack"):
            row, raw, *args = trial(hold)
            items = list(records(raw))
            for bad in (raw[:-1], raw+b"x", complete, pcap(items[:-1]), pcap(items+items[-1:])):
                with self.assertRaises(ValueError):
                    verify(row, bad, *args)
            for i in range(266 if hold == "data" else 280, len(items)):
                changed = items.copy()
                at, wire = items[i]
                changed[i] = [at, wire[:-1]+bytes([wire[-1] ^ 1])]
                with self.assertRaisesRegex(ValueError, "link authenticator"):
                    verify(row, pcap(changed), *args)

    def test_authenticated_contents(self):
        # Replace each interrupted group, keeping all four link tags valid.
        for hold, kind, start, pos, seq in (("data", DATA, 266, 40_960, 1),
                                            ("data", DATA, 270, 42_240, 2),
                                            ("ack", ACK, 280, TOTAL, 1)):
            row, raw, paths, ends, payload = trial(hold)
            for change, error in (("bytes", "interrupted contents"), ("seq", "IXB2 header"),
                                  ("key", "content authenticator"), ("nonce", "repeated nonce")):
                if change == "nonce" and seq != 2:
                    continue
                keys = ends[1] if change != "key" else ends[0]
                nonce = (1).to_bytes(12, "big") if change == "nonce" else None
                wires = frames(paths[1], keys, payload, kind, 40_960, pos, seq+int(change == "seq"),
                               wrong=change == "bytes", nonce=nonce)
                items = list(records(raw))
                for i in range(start, start+4):
                    items[i][1] = next(wires)
                with self.subTest(hold=hold, pos=pos, change=change), self.assertRaisesRegex(
                        ValueError, error):
                    verify(row, pcap(items), paths, ends, payload)

    def test_receiver_and_lost_submission(self):
        for hold in ("data", "ack"):
            row, *args = trial(hold)
            for patch in (dict(hold="other"), dict(source=2), dict(variant="inbound"),
                          dict(lost="00"*170), dict(sha256="00"*32)):
                with self.assertRaises(ValueError):
                    verify(dict(row, **patch), *args)
            for index in (33, -3) if hold == "ack" else (33,):
                changed = deepcopy(row)
                changed["receiver"][index][2]["ack"] = "00"*170
                with self.assertRaisesRegex(ValueError, "receiver ACK bytes"):
                    verify(changed, *args)
            row["receiver"][-2][2]["reason"] = "grant" if hold == "ack" else "retry"
            with self.assertRaises(ValueError):
                verify(row, *args)

    def test_handoff_and_expiry(self):
        for hold in ("data", "ack"):
            with self.assertRaisesRegex(ValueError, "retry time"):
                verify(*trial(hold, retry_shift=-1))
            row, raw, *args = trial(hold)
            items = list(records(raw))
            if hold == "data":
                items[266][0] = row["timing"]["events"][-2]["seen"]
            else:
                items[280][0] = row["exit_us"]-1
            with self.assertRaisesRegex(ValueError, "interrupted ingress"):
                verify(row, pcap(items), *args)
            items = list(records(raw))
            items[-1][0] = EXTENDED
            with self.assertRaisesRegex(ValueError, "ingress time"):
                verify(row, pcap(items), *args)
            for shift in (-1, SLACK, SLACK+1):
                changed = deepcopy(row)
                tx = changed["timing"]
                tx["events"][-1]["seen"] += shift
                tx["events"][-1]["at"] += shift
                tx["finished"] += shift
                if shift == SLACK:
                    verify(changed, raw, *args)
                else:
                    with self.assertRaisesRegex(ValueError, "sender expiry"):
                        verify(changed, raw, *args)

    def test_unconfirmed_is_terminal(self):
        for hold in ("data", "ack"):
            row, *args = trial(hold)
            for patch in (dict(op="accepted"), dict(op="expired"), dict(first=0), dict(lane=True),
                          dict(done=True)):
                changed = deepcopy(row)
                changed["timing"]["events"][-1].update(patch)
                with self.assertRaises(ValueError):
                    verify(changed, *args)
            row["timing"]["events"].append(dict(done=True))
            with self.assertRaises(ValueError):
                verify(row, *args)


if __name__ == "__main__":
    unittest.main()
