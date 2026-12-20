"""Synthetic timing-only records. Frame authentication is tested in test_trace20."""
from base64 import b64encode
from copy import deepcopy
import unittest

from timing20 import timing


def _sample(us, kind, first, offset):
    raw = bytearray(138)
    raw[14:19] = b"IXB2"+bytes([kind])
    raw[54:62], raw[62:70] = first.to_bytes(8, "big"), offset.to_bytes(8, "big")
    return dict(us=us, raw=b64encode(raw).decode("ascii"))


def _fixture(source=1, total=706561, mode="prefix7"):
    fault = mode != "control"
    cut = 327680 if total == 706561 else 499712000
    run = dict(total=total, size=total, source=source, mode=mode, complete=True, reopened="a"*64)
    rows = {node: dict(start_us=100, events={}, status="stopped", duplicates=0, samples=[])
            for node in (1, 2, 7, 8)}
    tx, rx, middle = rows[source], rows[3-source], rows[7]
    tx.update(groups=[], bytes=total, digest=run["reopened"], status="sent")
    rx.update(bytes=total, digest=run["reopened"], status="received")
    t, lane = 1000, 0
    for first in range(0, total, 327680):
        end = min(first+327680, total)
        if fault and first == cut:
            tx["groups"].append([0, cut, end, t, t+8000, 0, 0])
            tx["events"] = dict(attempt=t, retry=t+1_000_000, recovered=t+1_009_000, offset=cut)
            run.update(killed=7, signal="SIGKILL", killed_us=t+15000)
            middle.update(status="held", events=dict(hold=t+1100, held=t+12000), end_us=t+13000)
            if mode == "prefix7":
                for i in range(7, 256):
                    if total == 706561 or i == 7 or i >= 248:
                        middle["samples"].append(_sample(t+1100+(i-7)*40, 1, cut+i//8*10240, cut+i*1280))
                rx["duplicates"] = 7
            else:
                for i in range(32):
                    if total == 706561 or i in (0, 31):
                        middle["samples"].append(_sample(t+1100+i*300, 2, cut+i*10240, cut+(i+1)*10240))
                rx["duplicates"] = 256
            for i in range(min(8, rx["duplicates"])):
                rx["samples"].append(_sample(t+200+i*50, 1, cut, cut+i*1280))
            lane, t = 1, t+1_000_000
            rx["events"] = dict(first=cut, frontier=cut+1280*rx["duplicates"],
                                switch_us=t+200+(source == 2))
            for i in range(8):
                rx["samples"].append(_sample(t+200+i*50, 1, cut, cut+i*1280))
        tx["groups"].append([lane, first, end, t, t+8000, t+9000, t+9500])
        t += 10000
    tx["end_us"], rx["end_us"] = t, t+1
    for n in (7, 8):
        rows[n].setdefault("end_us", t+500)
    run["done_us"] = t+1000
    return rows, run, source, total, mode


class Timing(unittest.TestCase):
    def test_schedules(self):
        for size, count in ((706561, 3), (10**9, 3052)):
            for mode in ("control", "prefix7", "ackgroup"):
                for src in (1, 2):
                    loss = int(mode != "control")
                    self.assertEqual(timing(*_fixture(src, size, mode)), dict(
                        duration_us=count*10000-500+loss*1000000, retry_us=loss*1000000,
                        recovery_us=loss*1009000, max_group_us=9500+loss*1000000))

    def test_missing_and_modified_attempts(self):
        fixture = _fixture()
        for i, index, value in (
            (0, 0, False), (0, 4, 8499), (0, 5, 8000), (1, 2, 0), (1, 5, 50000),
            (2, 0, 0), (2, 1, 0), (2, 3, 1010999), (2, 5, 1020001), (3, 6, 0),
        ):
            data = deepcopy(fixture)
            data[0][1]["groups"][i][index] = value
            with self.subTest(i=i, index=index), self.assertRaises(ValueError):
                timing(*data)
        data = deepcopy(fixture)
        data[0][1]["groups"].pop()
        with self.assertRaises(ValueError):
            timing(*data)

    def test_driver_and_workers(self):
        for key, value in (("signal", "SIGTERM"), ("killed", 8), ("killed_us", 1011000),
                           ("done_us", 178000000), ("complete", 1), ("source", True),
                           ("total", 10**9), ("reopened", "0"*64)):
            data = _fixture()
            data[1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                timing(*data)
        for node, key, value in (
            (1, "duplicates", False), (1, "start_us", 1001), (2, "duplicates", 8),
            (2, "groups", []), (2, "status", "sent"), (7, "end_us", 22999),
            (7, "status", "stopped"), (8, "end_us", 9000), (8, "events", {"x": 1}),
        ):
            data = _fixture()
            data[0][node][key] = value
            with self.subTest(node=node, key=key), self.assertRaises(ValueError):
                timing(*data)
        data = _fixture(mode="control")
        data[1]["killed_us"] = 0
        with self.assertRaises(ValueError):
            timing(*data)

    def test_event_binding(self):
        for node, key, value in (
            (1, "offset", 0), (1, "attempt", 11111), (1, "retry", 1011001), (1, "recovered", 1020500),
            (2, "first", 0), (2, "frontier", 327680), (2, "switch_us", 1011201),
            (7, "hold", 12099), (7, "held", 13000), (7, "extra", 1),
        ):
            data = _fixture(mode="ackgroup")
            data[0][node]["events"][key] = value
            with self.subTest(node=node, key=key), self.assertRaises(ValueError):
                timing(*data)
        for node in (2, 7):
            data = _fixture()
            data[0][node]["samples"].pop()
            with self.assertRaises(ValueError):
                timing(*data)

    def test_exclusive_deadlines(self):
        for mode, index, limit in (("control", 0, 1000000), ("control", 2, 5000000),
                                   ("prefix7", 2, 2000000)):
            data = _fixture(mode=mode)
            rows, run = data[:2]
            groups = rows[1]["groups"]
            deadline = (groups[index][3] if mode == "control" else groups[1][3])+limit
            shift = deadline-groups[index][6]
            groups[index][6] = deadline-1
            for row in groups[index+1:]:
                row[3:] = [x+shift for x in row[3:]]
            for row in rows.values():
                if row["status"] != "held":
                    row["end_us"] += shift
            run["done_us"] += shift
            self.assertEqual(timing(*data)["max_group_us"], limit-1)
            groups[index][6] += 1
            with self.assertRaises(ValueError):
                timing(*data)


if __name__ == "__main__":
    unittest.main()
