"""Reconstruct local event streams from a separate in-memory IXO3 implementation."""
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"route-005")]
from replay21 import replay
from exchange import MemoryCircuit, OfflineControl, opening
from profile5 import view
from topology import PEERS, PROFILE, encrypt, path, sign, state
from bcp import build
from bcp.wire import decode_ethernet, digest


TOTAL = 706561
CHECKSUM = bytes.fromhex("92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a")
KEYS = tuple(bytes([n])*32 for n in range(1, 5))


class Capture(MemoryCircuit):
    def __init__(self):
        self.events = {n: [] for n in PEERS}
        self.raw = {}

    def hop(self, a, b, raw):
        key = digest(raw).hex()
        self.raw[key] = raw
        self.events[a].append([self.now, "tx", b, key])
        wire = super().hop(a, b, raw)
        self.events[b].append([self.now, "rx", a, key])
        return wire


class Scheduled(OfflineControl):
    def discover(self):
        self.circuit.now = 100_000
        super().discover()
        self.circuit.now = 5_100_000

    def wait_round(self):
        self.circuit.now += 1_400_000

    def propagate(self, destination):
        self.circuit.now = max(self.us(), 4_000_000)
        super().propagate(destination)

    def _choose(self, a, at, traffic, size, **kwargs):
        lane = sum(row[1] == "choose" for row in self.circuit.events[a])
        self.circuit.events[a].append([at, "choose", lane, 5+traffic])
        return super()._choose(a, at, traffic, size, **kwargs)


def fixture(source):
    with ExitStack() as stack:
        circuit = Capture()
        lab = Scheduled(source, circuit, stack)
        (_, contexts, _), _ = lab.open_pair(TOTAL, CHECKSUM, bytes(range(16)), KEYS)
        return circuit.events, circuit.raw, contexts, lab.sequence, lab.session


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            cls.cases = {source: fixture(source) for source in (1, 2)}

    def setUp(self):
        self.events = deepcopy(self.cases[1][0])
        self.raw = self.cases[1][1].copy()

    def reject(self, reason, total=TOTAL, checksum=CHECKSUM):
        with ExitStack() as stack, self.assertRaisesRegex(ValueError, reason):
            replay(self.events, self.raw, 1, total, checksum, stack)

    def replace_wire(self, key, wire):
        new = digest(wire).hex()
        for rows in self.events.values():
            for row in rows:
                if row[3] == key:
                    row[3] = new
        del self.raw[key]
        self.raw[new] = wire

    def test_public_profiles_agree(self):
        roster = [[key.public_key().public_bytes_raw().hex() for key in (sign(n), encrypt(n))]
                  for n in PEERS]
        self.assertEqual(view(roster), state())

    def test_all_320_frames_in_both_directions(self):
        for source, (events, raw, contexts, counts, links) in self.cases.items():
            with self.subTest(source=source), ExitStack() as stack:
                cores, lanes, sequences = replay(events, raw, source, TOTAL, CHECKSUM, stack)
                self.assertEqual(set(cores), set(PEERS))
                self.assertEqual(sequences, counts)
                self.assertEqual(sum(sequences.values()), 164)
                for (a, b), sid in links.items():
                    self.assertIn(sid, cores[a]._sessions)
                    self.assertEqual(cores[b]._floors[sid, a], sequences[a, b])
                for i, lane in enumerate(lanes):
                    nodes = path((3, 23)[i], 0, source)
                    sessions = [links[a, b] for a, b in zip(nodes, nodes[1:])]
                    self.assertEqual(lane, dict(nodes=nodes, context=contexts[i],
                                                data=KEYS[2*i], ack=KEYS[2*i+1], sessions=sessions))

    def test_choice_order_at_equal_time(self):
        rows = self.events[1]
        i = next(i for i, row in enumerate(rows) if row[1] == "choose")
        self.assertEqual(rows[i][0], rows[i+1][0])
        rows[i], rows[i+1] = rows[i+1], rows[i]
        self.reject("choice order")

    def test_receipt_crosses_a_second(self):
        # Delay only the second choice of reverse path and its seven hops.
        # The response must still carry the request's original issue time.
        chosen = next(row for row in self.events[2] if row[1:] == ["choose", 1, 6])
        at = chosen[0]
        for rows in self.events.values():
            for row in rows:
                if row is chosen or (row[1] != "choose" and self.raw[row[3]][20] == 6 and
                                     row[0] >= at):
                    row[0] += 1_000_000
        with ExitStack() as stack:
            replay(self.events, self.raw, 1, TOTAL, CHECKSUM, stack)

    def test_relay_cannot_export_before_local_admission(self):
        # A tie in the clock cannot make a future suffix available.
        for rows in self.events.values():
            for row in rows:
                if 4_000_000 <= row[0] < 5_100_000:
                    row[0] = 4_000_000
        rows = self.events[7]
        i = next(i for i, row in enumerate(rows) if row[0] == 4_000_000)
        self.assertEqual([row[1] for row in rows[i:i+2]], ["rx", "tx"])
        rows[i], rows[i+1] = rows[i+1], rows[i]
        self.reject("changed route suffix")

    def test_timer_and_causality(self):
        row = self.events[1][0]
        row[0] = 99_999
        self.reject("HELLO identity or timer")
        row[0] = 100_000
        self.events[row[2]][0][0] = 99_999
        self.reject("startup pairing")

    def test_missing_and_duplicate(self):
        rows = self.events[2]
        row = rows.pop()
        self.reject("startup events")
        rows.append(row)
        rows[-1] = rows[-1][:1] + next(e[1:] for e in rows[:-1] if e[1] == "rx")
        self.reject("repeated startup frame")

    def test_reindexed_invalid_signature(self):
        key = next(k for k, wire in self.raw.items() if wire[20] == 6)
        wire = self.raw[key]
        bad = wire[:-1]+bytes([wire[-1] ^ 1])
        self.raw[key] = bad
        self.reject("frame digest")
        self.replace_wire(key, bad)
        self.reject("AUTH_FAILED")

    def test_resigned_sequence_gap(self):
        key = next(k for k, wire in self.raw.items() if wire[20] == 5)
        wire = self.raw[key]
        frame = decode_ethernet(wire, PROFILE)[2]
        f = frame.fields
        signed = build.rewrap(frame, f["session"], f["sequence"]+1, 0, sign(1))
        self.replace_wire(key, wire[:14]+signed.encode())
        self.reject("sequence or session")

    def test_manifest(self):
        self.reject("IXO3 object", checksum=bytes(32))
        self.reject("IXO3 object", total=1_000_000_000)

    def test_signed_receipt_for_reversed_contexts(self):
        # BCP still authenticates this receipt. Only the IXO3 pair check
        # distinguishes the wrong order of the two context hashes.
        receipt = opening.receipt

        def reverse(source, plain, contexts):
            return receipt(source, plain, contexts[::-1])

        with patch.object(opening, "receipt", reverse):
            self.events, self.raw, *_ = fixture(1)
        self.reject("mismatched IXO3 receipt")

    def test_separate_bulk_policy(self):
        policy = type(state())
        original = policy.authorize_path

        def reject_bulk(view, *args, **kwargs):
            if kwargs.get("size") == denied:
                raise ValueError("bulk denied")
            return original(view, *args, **kwargs)

        for denied in (1308, 60):
            with self.subTest(size=denied), patch.object(policy, "authorize_path", reject_bulk):
                self.reject("bulk denied")


if __name__ == "__main__":
    unittest.main()
