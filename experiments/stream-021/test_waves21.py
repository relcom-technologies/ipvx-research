"""Reproduce local renewal histories in memory, including tied timestamps."""
from collections import deque
from contextlib import ExitStack
from copy import deepcopy
import unittest

from waves21 import FIRST, STEP, TTL, waves
from test_refresh21 import Local
from test_replay21 import Capture, Scheduled, TOTAL, CHECKSUM, KEYS
from replay21 import replay
from profile5 import elapsed, mac
from bcp.wire import digest, ethernet


class Fixture(Local):
    def tx(self, peer, frame):
        raw = ethernet(mac(peer), mac(self.n), frame.encode())
        key = digest(raw).hex()
        self.lab.circuit.raw[key] = raw
        self.lab.circuit.events[self.n].append([self.us(), "tx", peer, key])
        self.lab.pending.append((self.n, peer, key))

    def offer(self, k, lane):
        first = 3 if self.n == self.source else 0
        if k < first or (self.n <= 2 and k == 5):
            return
        if self.n <= 2 and k == first:
            if lane == 0:
                return
            lanes = (0, 1)
        else:
            lanes = (lane,)
        for i in lanes:
            self.lab.circuit.events[self.n].append([self.us(), "grant", k, i, FIRST+k*STEP+TTL])


def fixture(source, mode):
    with ExitStack() as stack:
        capture = Capture()
        lab = Scheduled(source, capture, stack)
        (_, contexts, _), _ = lab.open_pair(TOTAL, CHECKSUM, bytes(range(16)), KEYS)
        lab.pending = deque()
        roles = {n: Fixture(lab, n, contexts) for n in set().union(*lab.paths)}
        rows = {n: dict(start_us=FIRST+(3 if n == source else 0)*STEP+100) for n in roles}
        run = dict(source=source, mode=mode, total=TOTAL, done_us=FIRST+6*STEP)
        for n in roles:
            capture.events[n].append([FIRST-1, "ready"])

        def kill():
            run["killed_us"] = lab.us()
            roles[7].killed = True
            capture.events[7].append([lab.us(), "killed"])

        for k in range(6):
            capture.now = FIRST+k*STEP
            if k == 4 and mode == "prefix7":
                kill()
            # Give both directions the very same local timestamp. The
            # event index alone distinguishes the two sides of the stop.
            for origin in (1, 2):
                roles[origin].announce(k)
                while lab.pending:
                    a, b, key = lab.pending.popleft()
                    capture.events[b].append([lab.us(), "rx", a, key])
                    result = roles[b].core.receive(capture.raw[key], **elapsed(lab.us()))
                    roles[b].refresh(result.frame, lab.us())
                if k == 4 and mode == "ackgroup" and origin == 1:
                    kill()
            if k == 4:
                capture.events[source].append([lab.us()+1000, "sent"])
                capture.events[3-source].append([lab.us()+1000, "received"])
        for log in capture.events.values():
            log.append([lab.us()+1_100_000, "stop"])
        return capture.events, capture.raw, source, rows, run


def verify(data):
    events, raw, source, rows, run = data
    initial = {n: [e for e in entries if e[0] < FIRST and e[1] != "ready"]
               for n, entries in events.items()}
    with ExitStack() as stack:
        cores, lanes, sequences = replay(initial, raw, source, TOTAL, CHECKSUM, stack)
        return waves(events, raw, cores, lanes, sequences, source, rows, run)


class Waves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.control = fixture(1, "control")
        cls.broken = fixture(1, "prefix7")
        cls.partial = fixture(2, "ackgroup")

    def test_control_and_interrupted_rounds(self):
        good, lost, partial = map(verify, (self.control, self.broken, self.partial))
        self.assertEqual(len(good), 16)
        self.assertEqual(len(good[1, 0]), 2)
        self.assertEqual(good[1, 0][0], (FIRST+3*STEP, FIRST+3*STEP+TTL))
        self.assertEqual(len(good[2, 0]), 5)
        self.assertEqual(len(good[7, 0]), 6)
        self.assertEqual(len(lost[7, 0]), 4)
        self.assertEqual(len(lost[1, 0]), 1)
        self.assertEqual(len(lost[1, 1]), 2)
        self.assertEqual(len(partial[2, 0]), 2)
        self.assertEqual(len(partial[1, 0]), 4)
        self.assertEqual(len(partial[7, 0]), 4)
        self.assertEqual(len(partial[23, 1]), 6)

    def test_mandatory_grant_and_pair_order(self):
        for swap in (True, False):
            data = deepcopy(self.control)
            rows = data[0][1]
            i = next(i for i, e in enumerate(rows) if e[1] == "grant")
            if swap:
                rows[i], rows[i+1] = rows[i+1], rows[i]
            else:
                del rows[i]
            with self.assertRaises(ValueError):
                verify(data)

    def test_clock_and_grant_bounds(self):
        for action in ("deadline", "window", "ready", "stop"):
            data = deepcopy(self.control)
            rows = data[0][1]
            entry = next(e for e in rows if e[1] == "grant")
            if action == "deadline":
                entry[4] -= 1
            elif action == "window":
                entry[0] += 1_000_000
            elif action == "ready":
                rows.remove(next(e for e in rows if e[1] == "ready"))
            else:
                rows[-1][0] -= 200_000
            with self.subTest(action=action), self.assertRaises(ValueError):
                verify(data)

    def test_stop_within_a_wave(self):
        data = deepcopy(self.partial)
        log = data[0][7]
        i = next(i for i, e in enumerate(log) if e[1] == "killed")
        self.assertEqual(log[i-1][1], "tx")
        log[i-1], log[i] = log[i], log[i-1]
        with self.assertRaises(ValueError):
            verify(data)

    def test_invalid_signed_advertisement(self):
        data = deepcopy(self.control)
        events, raw = data[:2]
        item = next(e for e in events[1] if e[0] >= FIRST and e[1] == "tx")
        key = item[3]
        body = raw.pop(key)
        changed = body[:-1]+bytes([body[-1]^1])
        new = digest(changed).hex()
        raw[new] = changed
        for n in (1, item[2]):
            for event in events[n]:
                if event[1] in ("tx", "rx") and event[3] == key:
                    event[3] = new
        with self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
            verify(data)


if __name__ == "__main__":
    unittest.main()
