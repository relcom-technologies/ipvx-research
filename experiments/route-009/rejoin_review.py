"""Replay signed ROUTE-009 rejoin traffic without launching any participants."""
from contextlib import ExitStack
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from path_review import _Paths, bounded, canonical, check, digest, document, path as route_path, view
from profile8 import PROFILE, elapsed, mac, message
from protocol import PublicCore

SCHEMA = "IPvX/ROUTE-009/rejoin/1"
FRAMES = {"data": 292, "receipt": 299}


class _Rejoin(_Paths):
    def __init__(self, state, rows, stack, primary, backup, origin):
        super().__init__(state, rows, stack, nodes=primary+backup[1:-1])
        self.outbound = primary if origin == 1 else primary[::-1]
        self.returning = backup[::-1] if origin == 1 else backup
        self.edges = [(a, b) for route in (primary, backup) for a, b in zip(route, route[1:])]
        self.stamps = []

    def receive(self, flight):
        super().receive(flight)
        # Compare times signed by the same remote endpoint. Only the retry
        # receipt for block 1 actually reaches the origin on these schedules.
        n = self.outbound[0]
        if flight.dst != n:
            return
        k, f = flight.frame.kind, flight.frame.fields
        if ((k == 4 and f["path"] == self.outbound[1:]) or
                (k == 6 and f["path"] == self.returning and f["message"] == message(n, 1))):
            self.stamps.append((flight.received, f["issued"]))

    def active(self, us):
        """Check both peers of every modeled link, including the idle backup."""
        clock, ids = elapsed(us), {}
        for node, core in self.cores.items():
            for sid, link in core._sessions.items():
                a, b = link.initiator, link.responder
                peer = b if node == a else a
                check(node in (a, b) and (node, peer) not in ids and sid == link.identity
                      and sid in self.sessions and clock["now"] <= link.expires
                      and clock["monotonic"] <= link.monotonic_deadline, "ambiguous or expired session")
                ids[node, peer] = sid
        check(len(ids) == 28 and len(set(ids.values())) == 14 and
              all((a, b) in ids and ids[a, b] == ids.get((b, a)) for a, b in self.edges),
              "incomplete link agreement")
        return {edge: ids[edge] for edge in self.edges}

    def rejoin(self, primary, backup, mode, timing):
        n = self.outbound[0]
        self.run(primary, backup, n, mode)
        self.choices(5_250_002, primary, backup, 8)
        self.exchange(5_250_002, n, 8, backup)
        pos = 4 if mode == "data" else 3
        target = self.outbound[pos]
        peers = sorted((self.outbound[pos-1], self.outbound[pos+1]))
        boot = 5_375_000
        before = self.active(boot)
        # Model a fresh volatile core at the same registration and checkpoint.
        # The Ethernet recording cannot establish an OS exit or boot time.
        old = self.cores[target]
        self.cores[target] = PublicCore(PROFILE, target, mac(target), old.state, old.journal)
        probe = boot+400_000
        replies = [self.begin(probe, target, peer, probe+100) for peer in peers]
        for reply in replies:
            self.finish(reply)  # Includes the immediate short ROUTE from each peer.
        after = self.active(probe+100)
        changed = {edge for edge in before if before[edge] != after[edge]}
        check(len(changed) == 2 and changed == {edge for edge in before if target in edge},
              "wrong replacement links")
        self.choices(5_875_000, primary, backup, 9)
        self.exchange(5_875_000, n, 9, backup)

        early = timing == "early"
        refreshed = 6_000_000 if early else 6_750_000
        if not early:
            self.choices(6_125_000, primary, backup, 10)
            self.exchange(6_125_000, n, 10, backup)
        for route in (primary, primary[::-1]):
            self.route(refreshed, route)
        if early:
            self.choices(6_125_000, primary, backup, 10)
            self.exchange(6_125_000, n, 10, primary)
        check([us for us, _ in self.stamps] == [1_500_000, 3_250_000, refreshed]
              and self.stamps[0][1] < self.stamps[1][1] < self.stamps[2][1],
              "primary announcement and backup receipt issue order")
        self.exchange(6_875_000, n, 11, primary)
        self.exchange(7_000_000, 3-n, 1, primary)
        check(self.active(7_000_000) == after, "unexpected later session change")
        return target


def recording(path):
    raw = bounded(Path(path), 1 << 20)
    data = document(raw)
    check(type(data) is dict and canonical(data)+b"\n" == raw and data.get("schema") == SCHEMA and
          set(data) == {"schema", "primary", "backup", "mode", "timing", "roster", "frames"},
          "rejoin recording")
    i, j, mode, timing = (data[key] for key in ("primary", "backup", "mode", "timing"))
    check(type(i) is int and i in range(6) and type(j) is int and j in (i, (i+1) % 6),
          "rejoin indices")
    rows = data["frames"]
    check(type(mode) is str and mode in FRAMES and timing in ("early", "late")
          and type(rows) is list and len(rows) == FRAMES[mode], "rejoin case or frame count")
    primary, backup, n = route_path(3, i), route_path(23, j), 1+(i+j) % 2
    with ExitStack() as stack:
        replay = _Rejoin(view(data["roster"]), rows, stack, primary, backup, n)
        target = replay.rejoin(primary, backup, mode, timing)
        lost = sum(row[1] == -1 for row in rows)
        check(len(replay.trace) == len(rows) == replay.received+lost and lost == 1
              and replay.exchanges == 14 and replay.queued == 0 and len(replay.sessions) == 16,
              "rejoin coverage")
        octets = sum(len(row[4])//2 for row in rows)
        omitted = sum(len(row[4])//2 for row in rows if row[1] == -1)
        return dict(octets=octets, omitted=omitted, primary=i, backup=j, mode=mode, timing=timing, origin=n, target=target,
                    frames=len(rows), exchanges=replay.exchanges, lost=lost,
                    trace=digest(canonical(replay.trace)).hex(), evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: rejoin_review.py RECORDING")
    print(canonical(recording(sys.argv[1])).decode("ascii"))
