"""Replay signed in-memory refreshes across a complete participant outage."""
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-021"))
from test_waves21 import TOTAL, CHECKSUM, fixture
from replay21 import replay
from waves21 import FIRST, STEP, _delivery, waves
from topology import PROFILE, sign, state
from bcp.wire import decode_ethernet, digest, signing_inputs


def outage(source, mode):
    """Keep the original tap but truncate node 7 at its last callback."""
    data = fixture(source, mode)
    events, _, _, rows, run = data
    log = events[7]
    i = next(i for i, e in enumerate(log) if e[1] == "killed")
    at = log[i][0]
    rows[7]["end_us"] = at
    # Allow an advertisement already in flight at the snapshot.
    log[i:] = [[at+100, "held"]]
    run["killed_us"] = at+200
    return data


def audit(data, *, enabled=True):
    events, raw, source, rows, run = data
    initial = {n: [e for e in log if e[0] < FIRST and e[1] in ("tx", "rx", "choose")]
               for n, log in events.items()}
    with ExitStack() as stack:
        cores, lanes, sequences = replay(initial, raw, source, TOTAL, CHECKSUM, stack)
        grants = waves(events, raw, cores, lanes, sequences, source, rows, run, outage=enabled)
        return grants, cores[7]._floors.copy()


class Outage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cut = outage(1, "prefix7")
        cls.partial = outage(2, "ackgroup")

    def test_control_and_inflight(self):
        control = fixture(2, "control")
        self.assertEqual(audit(control), audit(control, enabled=False))
        for data in (self.cut, self.partial):
            events, raw = data[:2]
            grants, floors = audit(data)
            self.assertEqual(len(grants[7, 0]), 4)
            self.assertEqual(len(grants[23, 1]), 6)
            self.assertTrue(all(at < FIRST+5*STEP for (_, lane), history in grants.items()
                                if lane == 0 for at, _ in history))
            for peer in (4, 13):
                last = next(e for e in reversed(events[7]) if e[1:3] == ["rx", peer])
                fields = decode_ethernet(raw[last[3]], PROFILE)[2].fields
                self.assertEqual(floors[fields["session"], peer], fields["sequence"])
            with self.assertRaises(ValueError):
                audit(data, enabled=False)

    def test_unreceived_signatures(self):
        for peer, node in ((4, False), (13, True)):
            data = deepcopy(self.cut)
            events, raw = data[:2]
            tx = next(e for e in reversed(events[peer]) if e[1:3] == ["tx", 7])
            body = bytearray(raw.pop(tx[3]))
            if node:
                # Break only the extending node's proof, then sign the link again.
                frame = decode_ethernet(bytes(body), PROFILE)[2]
                body[-64*(1+len(frame.fields["path"]))] ^= 1
                changed = decode_ethernet(bytes(body), PROFILE)[2]
                body[-64:] = sign(peer).sign(signing_inputs(changed)["route_link"])
            else:
                body[-1] ^= 1
            tx[3] = digest(bytes(body)).hex()
            raw[tx[3]] = bytes(body)
            with self.subTest(peer=peer), self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
                audit(data)

    def test_only_link_suffix_from_snapshot_round(self):
        events, raw = self.cut[:2]
        tx = {e[3]: ((4, 7), e[0]) for e in events[4]
              if e[1:3] == ["tx", 7] and e[0] >= FIRST+4*STEP}
        held = events[7][-1][0]
        self.assertEqual(len(tx), 2)
        with self.assertRaisesRegex(ValueError, "unexpected missing refresh"):
            _delivery(tx, {}, held+STEP, raw, state())
        final = next(reversed(tx))
        with self.assertRaisesRegex(ValueError, "refresh delivery"):
            _delivery(tx, {final: tx[final]}, held, raw, state())

    def test_snapshot_bounds_and_coverage(self):
        for change in ("early", "late", "nonfinal", "killed", "missing_tx",
                       "primary_grant", "alternate_gap"):
            data = deepcopy(self.cut)
            events, _, _, rows, run = data
            log = events[7]
            if change == "early":
                rows[7]["end_us"] = log[-1][0]+1
            elif change == "late":
                run["killed_us"] = log[-1][0]-1
            elif change == "nonfinal":
                log.append(log[-1])
            elif change == "killed":
                log[-1][1] = "killed"
            elif change == "missing_tx":
                events[4].remove(next(e for e in reversed(events[4]) if e[1:3] == ["tx", 7]))
            elif change == "primary_grant":
                events[4].insert(-1, [FIRST+5*STEP, "grant", 5, 0, FIRST+8*STEP])
            else:
                events[23].remove(next(e for e in reversed(events[23]) if e[1] == "rx"))
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit(data)


if __name__ == "__main__":
    unittest.main()
