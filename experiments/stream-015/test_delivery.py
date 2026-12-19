"""Generate STREAM-015 endpoint logs and IXB2 frames in memory."""
from hashlib import sha256
import unittest

from audit_delivery import verify
from audit_bulk import ACK, GRANT, EXTENDED, PACKET, PCAP
from test_audit_time import trial
from test_verify14 import frames
from topology import path


def synthetic(variant, *, source=1, grant_sent=2_570_000, request=2_500_000, retry_shift=0):
    row, groups = trial("final", grant_sent=grant_sent, retry_shift=retry_shift)
    payload = bytes(range(256))*170
    row.update(source=source, variant=variant, sha256=sha256(payload).hexdigest())
    timing = row["timing"]
    events = timing["events"]
    events[-1]["digest"] = row["sha256"]
    events.insert(9, dict(op="renew", lane=1, at=request, seen=request+5, until=EXTENDED))
    if variant != "pass":
        # Cut before the sender gets its grant. Only the inbound loss
        # preserves an earlier successful grant at the receiver.
        events[10:] = [dict(op="expired", lane=1, at=GRANT, seen=GRANT+5)]
        timing["finished"] = GRANT+10
        if variant == "outbound":
            timing["renewed"] = None
        expiry = GRANT if variant == "outbound" else EXTENDED
        row["receiver"][35+int(variant == "inbound"):] = [
            [None, expiry+15, dict(op="closed", at=expiry, reason="grant", partial=False)],
            [None, expiry+25, dict(done=True)],
        ]
        row["exit_us"] = expiry+35
        groups = [g for g in groups if g[0] == 0]

    paths, ends = [], []
    for lane, branch in enumerate((3, 23)):
        key = [sha256(bytes([source, lane, i])).digest() for i in range(17)]
        paths.append(dict(nodes=list(path(branch, 2, source)), context=key[0], until=GRANT,
                          forward=key[1:8], reverse=key[8:15]))
        ends.append(dict(data=key[15], ack=key[16]))

    raw = bytearray(PCAP)
    seq, acks = {}, []
    for lane, kind, first, pos, start, end in groups:
        seq[lane, kind] = seq.get((lane, kind), 0)+1
        issued = frames(paths[lane], ends[lane], payload, kind, first, pos, seq[lane, kind])
        for hop, frame in enumerate(issued):
            now = end if hop == 6 else start+hop
            raw.extend(PACKET.pack(*divmod(now, 1_000_000), len(frame), len(frame)))
            raw.extend(frame)
            if hop == 0 and kind == ACK:
                acks.append(frame.hex())
    row["lost"] = next(frames(paths[0], ends[0], payload, ACK, 40_960, len(payload), 5)).hex()
    acks.insert(4, row["lost"])
    replies = [r for _, _, r in row["receiver"] if r.get("ack")]
    for reply, ack in zip(replies, acks, strict=True):
        reply["ack"] = ack
    return row, bytes(raw), paths, ends, payload


class Delivery(unittest.TestCase):
    def test_both_directions(self):
        for source in (1, 2):
            for variant in ("pass", "outbound", "inbound"):
                row, *inputs = synthetic(variant, source=source)
                with self.subTest(source=source, variant=variant):
                    summary = verify(row, *inputs)
                    if variant == "pass":
                        remaining = EXTENDED-row["timing"]["events"][-1]["at"]
                        self.assertEqual(summary, dict(edges=287, octets=362_390, accepted_acks=5,
                            compared_bytes=2560, wait_us=5_000_000, recovery_us=5_000_120,
                            grant_left_us=remaining))
                    else:
                        self.assertEqual(summary, dict(edges=266, octets=341_348, accepted_acks=4,
                                                       compared_bytes=0))
                        self.assertLess(row["timing"]["finished"], row["exit_us"])

    def test_request_and_grant_windows(self):
        verify(*synthetic("pass", request=2_650_000, grant_sent=2_700_000))
        verify(*synthetic("pass", grant_sent=2_999_974))
        for request in (2_499_999, 2_650_001):
            with self.assertRaisesRegex(ValueError, "renewal request"):
                verify(*synthetic("outbound", request=request))
        # The sender sees the grant exactly 500,000 us after request observation.
        with self.assertRaisesRegex(ValueError, "sender grant"):
            verify(*synthetic("pass", grant_sent=2_999_975))
        for sent in (2_500_004, 3_000_001):
            with self.assertRaises(ValueError):
                verify(*synthetic("inbound", grant_sent=sent))
        with self.assertRaisesRegex(ValueError, "retry time"):
            verify(*synthetic("pass", retry_shift=-1))

    def test_terminal_clock_bounds(self):
        for variant in ("outbound", "inbound"):
            for shift in (-1, 150_000, 150_001):
                for sender in (True, False):
                    row, *inputs = synthetic(variant)
                    if sender:
                        event = row["timing"]["events"][-1]
                        event["at"] += shift
                        event["seen"] += shift
                        row["timing"]["finished"] += shift
                    else:
                        row["receiver"][-2][2]["at"] += shift
                        row["receiver"][-2][1] += shift
                        row["receiver"][-1][1] += shift
                        row["exit_us"] += shift
                    with self.subTest(variant=variant, sender=sender, shift=shift):
                        if shift == 150_000:
                            verify(row, *inputs)
                        else:
                            with self.assertRaisesRegex(ValueError, "expiry"):
                                verify(row, *inputs)

    def test_no_unrequested_extension(self):
        for variant in ("outbound", "inbound"):
            for change in (dict(op="granted"), dict(lane=True), dict(until=EXTENDED+1),
                           dict(extra=0)):
                row, *inputs = synthetic(variant)
                row["timing"]["events"][9].update(change)
                with self.assertRaises(ValueError):
                    verify(row, *inputs)
            row, *inputs = synthetic(variant)
            row["timing"]["events"].append(dict(done=True))
            with self.assertRaises(ValueError):
                verify(row, *inputs)
            row, *inputs = synthetic(variant)
            row["timing"]["renewed"] = 2_580_000
            with self.assertRaises(ValueError):
                verify(row, *inputs)
            row, *inputs = synthetic(variant)
            row["receiver"][-2][2].update(reason="retry")
            with self.assertRaises(ValueError):
                verify(row, *inputs)

    def test_exact_capture_and_ack(self):
        _, complete, *_ = synthetic("pass")
        for variant in ("outbound", "inbound"):
            row, raw, *inputs = synthetic(variant)
            for changed in (raw[:-1], raw+b"x", complete):
                with self.assertRaises(ValueError):
                    verify(row, changed, *inputs)
            with self.assertRaises(ValueError):
                verify(dict(row, lost="00"*170), raw, *inputs)
            row["receiver"][33][2]["ack"] = "00"*170
            with self.assertRaisesRegex(ValueError, "receiver ACK bytes"):
                verify(row, raw, *inputs)

    def test_order_and_binding(self):
        for variant in ("outbound", "inbound", "pass"):
            row, *inputs = synthetic(variant)
            for changed in (dict(source=2), dict(sha256="00"*32), dict(exit_us=0),
                            dict(variant="anything"), dict(fault="prefix7")):
                with self.assertRaises(ValueError):
                    verify(dict(row, **changed), *inputs)
            row["timing"]["stopped"] = row["receiver"][34][1]-1
            with self.assertRaisesRegex(ValueError, "loss order"):
                verify(row, *inputs)
            row, *inputs = synthetic(variant)
            row["timing"]["finished"] = row["timing"]["events"][-1]["seen"]+150_001
            with self.assertRaisesRegex(ValueError, "sender exit"):
                verify(row, *inputs)
            row, *inputs = synthetic(variant)
            row["receiver"][34][2]["limit"] += 1
            with self.assertRaises(ValueError):
                verify(row, *inputs)


if __name__ == "__main__":
    unittest.main()
