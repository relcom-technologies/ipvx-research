"""Read a ROUTE-009 two-path recording using only public state and Ethernet sends."""
from contextlib import ExitStack
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from transit_review import _Replay, _edges
from profile8 import canonical, check, connection, elapsed, message, path, payload, view
from capture_reader import bounded, document
from bcp import build
from bcp.wire import digest
from select_path import choose


SCHEMA = "IPvX/ROUTE-009/paths/1"
FRAMES = {"steady": 196, "data": 200, "receipt": 207}


class _Paths(_Replay):
    def choices(self, us, primary, backup, j):
        """Both first hops stay up. Only the disjoint policy skips the primary."""
        clock = elapsed(us)
        for src in (1, 2):
            dst = 3-src
            p, s = (primary, backup) if src == 1 else (primary[::-1], backup[::-1])
            core = self.cores[src]
            up = {}
            for sid, link in core._sessions.items():
                peer = link.responder if src == link.initiator else link.initiator
                if clock["now"] <= link.expires and clock["monotonic"] <= link.monotonic_deadline:
                    up.setdefault(peer, set()).add(sid)
            check(set(up) == {p[1], s[1]} and all(len(ids) == 1 for ids in up.values()),
                  "endpoint sessions")
            request = digest(payload(dst, j))
            receipt = build.receipt_plaintext(dst, message(dst, j), request, 2, request)
            for traffic, plain in enumerate((payload(src, j), receipt)):
                opts = dict(destination=dst, connection=(connection(src, dst), 1), up=up,
                            traffic=traffic, size=len(plain)+16, **clock)
                first = choose(core, **opts)
                other = choose(core, disjoint_from=first.nodes, **opts)
                for pick, expected in ((first, p), (other, s)):
                    check(pick.nodes == expected and pick.edges == _edges(expected) and
                          up[expected[1]] == {pick.session}, "endpoint route choice")

    def exchange(self, us, origin, j, nodes, loss=None):
        forward = nodes if origin == 1 else nodes[::-1]
        self.leg(us, origin, j, 5, nodes=forward, lost=loss == "data")
        if loss != "data":
            self.leg(us, origin, j, 6, nodes=forward[::-1], lost=loss == "receipt")

    def run(self, primary, backup, origin, mode):
        # Each endpoint can accept just one HELLO per second across both ports.
        for nodes in (primary, backup):
            a, b, c, d, e, f, g, h = nodes
            links = ((b, c), (c, d), (d, e), (g, f))
            if nodes == primary:
                links = ((b, a),) + links + ((g, h),)
            for src, dst in links:
                self.finish(self.begin(100_000, src, dst))
        for src, dst in ((backup[1], backup[0]), (backup[6], backup[7]),
                         (primary[5], primary[4]), (backup[5], backup[4])):
            self.finish(self.begin(1_250_000, src, dst))
        for nodes in (primary, primary[::-1], backup, backup[::-1]):
            self.route(1_500_000, nodes)
        self.choices(2_000_000, primary, backup, 0)
        for source in (1, 2):
            self.exchange(2_000_000, source, 0, primary)
        self.exchange(2_250_000, origin, 1, primary, mode)
        self.choices(3_250_000, primary, backup, 1)
        if mode != "steady":
            self.exchange(3_250_000, origin, 1, backup)
        for j in range(2, 8):
            self.exchange(3_250_000+(j-1)*125_000, origin, j, primary if mode == "steady" else backup)


def review(data):
    check(type(data) is dict and set(data) == {"schema", "primary", "backup", "mode", "roster", "frames"}
          and data["schema"] == SCHEMA, "path recording")
    i, j, mode, rows = data["primary"], data["backup"], data["mode"], data["frames"]
    check(all(type(n) is int and n in range(6) for n in (i, j)), "path indices")
    check(type(mode) is str and mode in FRAMES and type(rows) is list and len(rows) == FRAMES[mode],
          "mode or frame count")
    primary, backup, origin = path(3, i), path(23, j), 1+(i+j)%2
    with ExitStack() as stack:
        replay = _Paths(view(data["roster"]), rows, stack, nodes=primary+backup[1:-1])
        replay.run(primary, backup, origin, mode)
        lost = sum(row[1] == -1 for row in rows)
        check(lost == int(mode != "steady") and len(rows) == len(replay.trace) == replay.received+lost
              and len(replay.sessions) == 14 and replay.exchanges == 9 and replay.queued == 0,
              "incomplete path replay")
        return dict(mode=mode, primary=i, backup=j, origin=origin, frames=len(rows),
                    exchanges=replay.exchanges, lost=lost, trace=digest(canonical(replay.trace)).hex())


def recording(path):
    raw = bounded(Path(path), 1 << 20)
    data = document(raw)
    check(canonical(data)+b"\n" == raw, "noncanonical path recording")
    return dict(review(data), evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: path_review.py RECORDING")
    print(canonical(recording(sys.argv[1])).decode("ascii"))
