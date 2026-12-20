"""Replay public grant-update recordings under the declared synthetic views.

The frames show whether block 11 was sent. They do not establish which
local policy ran, why a request was discarded or what an endpoint decrypted.
"""
from contextlib import ExitStack
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gap_review import _Gap, bounded, canonical, check, digest, document, route_path, view
from grant_updates import CASES, POLL, REFRESH, change
from path_review import _edges
from profile8 import PROFILE, connection, elapsed
from topology import state_root

SCHEMA = "IPvX/ROUTE-009/grants/1"


class _Grants(_Gap):
    def __init__(self, *args, update, sent):
        super().__init__(*args, case="before" if sent else "silent")
        self.update = update
        self.points = []

    def publish(self, us):
        origin = self.outbound[0]
        core = self.cores[origin]
        state = change(core.state, origin, self.update, us)
        latest = state.latest
        point = latest.checkpoint
        check(state.packet == core.state.packet and state.attestation == core.state.attestation
              and point.state_root == state_root(latest.nodes, latest.edges, latest.connections),
              "grant snapshot binding")
        state.check(PROFILE, core.state.packet.checkpoint, elapsed(us)["now"])
        core.journal.checkpoint(point, state.attestation.latest_extends_saved)
        core.state = state
        self.points.append(point)

    def exchange(self, us, origin, j, nodes, loss=None):
        if us == 6_875_000:
            # _Gap moves this exchange to REFRESH or suppresses it. Both
            # announcements have already been received under the first update.
            self.publish(REFRESH)
            if self.case == "before":
                # The inherited replay binds the two signed paths to these
                # exact hops. Check both directions at the sender as well.
                state = self.cores[origin].state
                for route, traffic, size in ((self.outbound, 0, 224), (self.outbound[::-1], 1, 186)):
                    state.authorize_path(route, _edges(route), connection=(connection(route[0], route[-1]), 1),
                                         traffic=traffic, size=size, max_hops=7)
        super().exchange(us, origin, j, nodes, loss)
        if us == 6_125_000 and j == 10:
            self.publish(POLL)


def recording(path):
    raw = bounded(Path(path), 1 << 20)
    data = document(raw)
    check(set(data) == {"schema", "primary", "backup", "mode", "case", "policy", "roster", "frames"}
          and data["schema"] == SCHEMA and raw.isascii() and canonical(data)+b"\n" == raw,
          "grant recording")
    i, j, mode, case, policy = (data[key] for key in ("primary", "backup", "mode", "case", "policy"))
    check(type(i) is int and i == 1 and type(j) is int and j in (1, 2), "grant indices")
    check(mode in ("data", "receipt") and case in CASES and policy in ("original", "paired"),
          "grant case or policy")
    sent = case == "same" or (policy == "paired" and case in ("advance", "enroll"))
    rows = data["frames"]
    check(type(rows) is list and len(rows) == (264 if mode == "data" else 271) + 14*sent,
          "grant frame count")
    primary, backup, origin = route_path(3, i), route_path(23, j), 1+(i+j) % 2
    with ExitStack() as stack:
        replay = _Grants(view(data["roster"]), rows, stack, primary, backup, origin, update=case, sent=sent)
        target = replay.rejoin(primary, backup, mode, "late")
        trace = replay.trace
        omitted = [row for row in trace if row[1] == -1]
        direction = replay.outbound if mode == "data" else replay.outbound[::-1]
        check(len(omitted) == 1 and target == direction[4] and
              omitted[0][:5] == [2_250_000, -1, direction[3], target, 5 if mode == "data" else 6],
              "grant omission")
        check(len(trace) == len(rows) == replay.received+1 and not replay.waiting and not replay.queued
              and replay.exchanges == 12+sent and len(replay.sessions) == 16 and len(replay.points) == 2,
              "grant coverage")
        tail = [row for row in trace if row[0] >= REFRESH]
        check([row[4] for row in tail] == [4]*14 + ([5]*7 + [6]*7)*sent
              and all(row[:2] == [REFRESH, REFRESH] for row in tail), "grant final delivery order")
        return dict(octets=sum(row[5] for row in trace), omitted=omitted[0][5],
                    primary=i, backup=j, mode=mode, case=case, policy=policy, origin=origin, target=target,
                    frames=len(rows), exchanges=replay.exchanges, lost=len(omitted),
                    heights=[point.number for point in replay.points],
                    points=[point.encode().hex() for point in replay.points],
                    trace=digest(canonical(trace)).hex(), evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: grant_review.py RECORDING")
    print(canonical(recording(sys.argv[1])).decode("ascii"))
