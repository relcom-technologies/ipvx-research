"""Synthetic elapsed clocks for the two STREAM-014 interruptions."""
import unittest

from audit_time import verify


def trial(fault, *, retry_shift=0, grant_sent=2_500_000):
    final = fault == "final"
    cut = 4 if final else 2
    timing = dict(events=[], renewed=None)
    groups, rx = [], []
    row = dict(source=1, fault=fault, sha256="ab"*32, timing=timing, receiver=rx)
    now = 1000

    def sender(op, **fields):
        timing["events"].append(dict(op=op, at=now-5, seen=now, **fields))

    def receiver(op, sent=None, **fields):
        rx.append([sent, now, dict(op=op, at=now-15, **fields)])

    # The observer starts first. Each endpoint has a different offset.
    for lane, batches in ((0, range(cut+1)), (1, range(cut, 5))):
        for batch in batches:
            first = batch * 10_240
            count = 2 if batch == 4 else 8
            end = first + count*1280
            lost = batch == cut and lane == 0
            retry = batch == cut and lane == 1
            if retry:
                now = initial + (5_000_000 if final else 1_000_000) + retry_shift
                deadline = initial-5 + (7_000_000 if final else 2_000_000)
            else:
                initial = now
                deadline = now-5 + (5_000_000 if batch == 4 else 1_000_000)
            sender("batch", lane=lane, first=first, deadline=deadline)
            for i in range(7 if lost and not final else count):
                pos = first+i*1280
                groups.append([lane, 1, first, pos, now+10, now+20])
                now += 30
                ack = "" if i+1 < count else "cd"*(170 if batch == 4 else 138)
                duplicate = retry and (final or i < 7)
                cursor = pos+1280
                receiver("data", now-5, p=cursor, f=(43_520 if final else 29_440)
                         if duplicate else cursor, matches=int(duplicate), lane=lane, ack=ack)
            if lost:
                if final:
                    now += 10
                    receiver("sealed", limit=now-15+7_000_000)
                timing["stopped"] = now+10
                if final:
                    timing["renewed"] = grant_sent
                    now = grant_sent+10
                    receiver("granted", grant_sent, lane=1, until=6_700_000)
                    now += 20
                    sender("granted", lane=1, until=6_700_000)
                continue
            if batch == 4:
                now += 10
                receiver("closed", reason="retry", partial=False)
                rx.append([None, now+10, dict(done=True)])
                now += 20
                row["exit_us"] = now
            groups.append([lane, 2, first, end, now+10, now+20])
            now += 30
            sender("accepted", end=end, digest=row["sha256"] if batch == 4 else "")
            now += 10
    timing["finished"] = now
    return row, groups


class Timelines(unittest.TestCase):
    def test_exact_wait_and_latest_refresh(self):
        for fault, wait, recovery, until in (("prefix7", 1_000_000, 1_000_270, 4_000_000),
                                              ("final", 5_000_000, 5_000_120, 6_700_000)):
            row, groups = trial(fault, grant_sent=3_150_000)
            at = row["timing"]["events"][-1]["at"]
            self.assertEqual(verify(row, groups), dict(wait_us=wait, recovery_us=recovery,
                                                       grant_left_us=until-at))
            with self.assertRaisesRegex(ValueError, "retry time"):
                verify(*trial(fault, retry_shift=-1))

    def test_exclusive_deadlines(self):
        for fault in ("prefix7", "final"):
            row, groups = trial(fault)
            events = row["timing"]["events"]
            if fault == "prefix7":
                # Advance the clock before the retry, keeping the original deadline.
                shift = 2_000_000-verify(row, groups)["recovery_us"]
            else:
                shift = verify(row, groups)["grant_left_us"]
            verify(*trial(fault, retry_shift=shift-1))
            with self.assertRaisesRegex(ValueError, "ACK acceptance"):
                verify(*trial(fault, retry_shift=shift))
            next(e for e in events if e["op"] == "batch" and e["lane"] == 1)["deadline"] += 1
            with self.assertRaises(ValueError):
                verify(row, groups)

    def test_malformed_receiver_events(self):
        for fault in ("prefix7", "final"):
            for change in (dict(matches=0), dict(f=21_760), dict(p=0), dict(lane=True),
                           dict(extra=True), dict(ack="dd"*138)):
                row, groups = trial(fault)
                duplicate = next(e for _, _, e in row["receiver"] if e.get("matches"))
                duplicate.update(change)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    verify(row, groups)
        for index, change in ((-1, dict(done=1)), (-2, dict(partial=0)), (-3, dict(ack="")),
                              (-3, dict(ack="CD"*170)), (-3, dict(ack="gg"*170))):
            row, groups = trial("final")
            row["receiver"][index][2].update(change)
            with self.assertRaises(ValueError):
                verify(row, groups)

    def test_handoff_and_clock_bounds(self):
        for mutate in (
            lambda r, g: r["receiver"][0][2].update(at=r["receiver"][0][2]["at"]-20),
            lambda r, g: r["receiver"][0].__setitem__(0, g[0][-1]-1),
            lambda r, g: r["receiver"][1].__setitem__(0, r["receiver"][0][1]-1),
            lambda r, g: r.update(exit_us=g[-1][4]+1),
            lambda r, g: r.update(exit_us=r["receiver"][-1][1]-1),
            lambda r, g: r["timing"].update(stopped=g[0][4]),
            lambda r, g: r["timing"].update(finished=r["timing"]["events"][-1]["seen"]),
            lambda r, g: r["timing"]["events"][-1].update(digest=""),
            lambda r, g: r["timing"]["events"][0].update(lane=False),
            lambda r, g: g[0].__setitem__(4, r["timing"]["events"][0]["seen"]),
            lambda r, g: g[-1].__setitem__(5, r["timing"]["events"][-1]["seen"]),
        ):
            row, groups = trial("prefix7")
            mutate(row, groups)
            with self.assertRaises(ValueError):
                verify(row, groups)

    def test_seal_and_renewal(self):
        for when in (2_499_999, 3_150_001):
            with self.assertRaises(ValueError):
                verify(*trial("final", grant_sent=when))
        for issue in ("no-seal", "anchor", "early-stop", "receiver", "sender", "order", "dispatch"):
            row, groups = trial("final")
            timing = row["timing"]
            sealed = next(t for t in row["receiver"] if t[2].get("op") == "sealed")
            renewed = next(t for t in row["receiver"] if t[2].get("op") == "granted")
            granted = next(e for e in timing["events"] if e["op"] == "granted")
            if issue == "no-seal":
                row["receiver"].remove(sealed)
            elif issue == "anchor":
                sealed[2]["limit"] += 1
            elif issue == "early-stop":
                timing["stopped"] = sealed[1]-1
            elif issue == "receiver":
                renewed[2]["until"] += 1
            elif issue == "sender":
                granted["lane"] = 0
            elif issue == "order":
                granted["seen"] = renewed[1]-1
                granted["at"] = granted["seen"]-10
            else:
                timing["renewed"] += 1
            with self.subTest(issue=issue), self.assertRaises(ValueError):
                verify(row, groups)


if __name__ == "__main__":
    unittest.main()
