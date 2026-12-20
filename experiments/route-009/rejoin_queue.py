"""Offline two-path queue with recovery of exactly one supplier process."""
from contextlib import ExitStack
from pathlib import Path
from secrets import token_bytes
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from path_queue import (Channel, TwoPaths, canonical, check, choose, connection, digest,
                        elapsed, message, path, payload, port, uint, wiring)
from fresh_return import FreshReturn
from transit_queue import advertise
from bcp.wire import Reject


SCHEMA = "IPvX/ROUTE-009/rejoin/1"
MODES = ("data", "receipt")
TIMINGS = ("early", "late")


class Relaunch(Channel):
    """The queue observes readiness and wire bytes, never the child itself."""
    recovering = None

    def boot_again(self, node, at):
        check(self.recovering is None and self.ready[node], "unexpected restart")
        self.recovering = node
        self.installed[node].clear()
        check(self.event(dict(node=node, op="boot", peer=0, us=at, frame="")) is None, "restart output")

    def event(self, event):
        node = event["node"]
        if node != self.recovering:
            return super().event(event)
        port.send_value(event)
        reply = port.document(port.line(4096))
        sample = port.validate(event, reply)
        check(reply["Disposition"] == reply["Code"] == "", "recovery refusal")
        if event["op"] == "rx" and bytes.fromhex(event["frame"])[20] == 4:
            self.installed[node].add(event["peer"])
        pending = sorted(set(port.PEER_LINKS[node]) - self.installed[node])
        self.ready[node] = reply["Ready"]
        check(sample[5] == pending and self.ready[node] == (not pending), "return before readiness")
        if self.ready[node]:
            self.recovering = None
        if reply["Frames"]:
            frame, = reply["Frames"]
            return frame["Peer"], bytes.fromhex(frame["Frame"])


class Rejoin(TwoPaths):
    def relaunch(self, target):
        check(self.stopped == target, "missing original stop")
        self.channel.boot_again(target, 5_375_000)
        self.stopped = None
        peers = sorted(port.PEER_LINKS[target])
        at = 5_775_100
        replies = [self.begin(target, peer, at-100, at) for peer in peers]
        for peer, challenge in zip(peers, replies, strict=True):
            confirm = self.receive(peer, target, challenge, at)
            raw = self.send(target, peer, confirm, at)
            answer = self.receive(target, peer, raw, at)
            if peer in self.core:
                check(answer.action == "ADMIT_SESSION", "outer peer did not install")
                now = elapsed(at)["now"]
                answer = advertise(port.PROFILE, self.point, self.snapshot.nodes[peer],
                                   self.sign[peer], *self.counter(peer, target),
                                   token_bytes(32), now, now+2)
            direct = self.send(peer, target, answer, at)
            check(direct[20] == 4 and self.receive(peer, target, direct, at) is None,
                  "missing or forwarded short announcement")
        check(all(self.channel.ready.values()), "not ready on both ports")

    def availability(self, early):
        # No information about the process or its peers goes to either selector.
        clock = elapsed(6_500_001)
        available = []
        for src in (1, 2):
            opts = dict(destination=3-src, connection=(connection(src, 3-src), 1),
                        traffic=0, size=224, up=self.up(src), **clock)
            for route in (self.primary, self.backup):
                oriented = route if src == 1 else route[::-1]
                try:
                    pick = choose(self.core[src], via=oriented, **opts)
                except Reject as err:
                    check(err.code == "NO_AUTHORIZED_ROUTE" and (not early or route == self.backup),
                          "missing renewed primary")
                else:
                    check(early and route == self.primary and pick.nodes == oriented,
                          "unexpected surviving path")
            try:
                selected = self.flows[src].initial(6_500_001, 224, up=self.up(src),
                                                   now=clock["now"], clock_trusted=True)
            except Reject as err:
                check(not early and err.code == "NO_AUTHORIZED_ROUTE", "unexpected unavailable route")
                available.append(False)
            else:
                check(early and selected.nodes == (self.primary if src == 1 else self.primary[::-1]),
                      "unexpected flow selection")
                available.append(True)
        return all(available)

    def verify_endpoints(self, origin, mode):
        check(self.completed == 14 and self.duplicates == int(mode == "receipt")
              and all(flow.pending is None for flow in self.flows.values()), "incomplete exchanges")
        for src in (1, 2):
            count = 12 if src == origin else 2
            data = [payload(src, index) for index in range(count)]
            check(self.files[src] == data, "reconstructed object")
            expected = {(uint(src, 32), message(src, k), digest(block)) for k, block in enumerate(data)}
            received = list(self.core[3-src].journal.db.execute("SELECT source,message,request FROM deliveries"))
            receipts = list(self.core[src].journal.db.execute(
                "SELECT source,message,phase,result,error FROM receipts"))
            check(len(received) == len(receipts) == count and set(received) == expected
                  and set(receipts) == {(s, m, 2, digest(h), None) for s, m, h in expected},
                  "endpoint journals")

    def run(self, i, j, mode, timing):
        n = 1+(i+j) % 2
        p, s = path(3, i, n), path(23, j, n)
        self.flows[n] = FreshReturn(self.core[n], 3-n, (connection(n, 3-n), 1))
        self.run_pair(i, j, mode)
        check(self.choices == [p, s, s, s], "hold observations")
        self.block(n, 8, 5_250_002, expected=self.backup)
        self.relaunch(p[4 if mode == "data" else 3])
        self.block(n, 9, 5_875_000, expected=self.backup)
        early = timing == "early"
        if early:
            self.announce(self.primary, 6_000_000)
            self.announce(self.primary[::-1], 6_000_000)
        self.block(n, 10, 6_125_000, expected=self.primary if early else self.backup)
        self.available = self.availability(early)
        if not early:
            self.announce(self.primary, 6_750_000)
            self.announce(self.primary[::-1], 6_750_000)
        self.block(n, 11, 6_875_000, expected=self.primary)
        self.block(3-n, 1, 7_000_000, expected=self.primary)
        self.verify_endpoints(n, mode)
        return dict(schema=SCHEMA, primary=i, backup=j, mode=mode, timing=timing,
                    roster=self.roster, frames=self.frames)


def run(i, j, mode, timing, dest):
    check(i in range(6) and j in (i, (i+1) % 6) and mode in MODES and timing in TIMINGS, "parameters")
    check(not dest.exists() and not dest.is_symlink(), "new recording required")
    with ExitStack() as stack:
        trial = Rejoin(stack, Relaunch(wiring(i, j), SCHEMA), i, j)
        raw = canonical(trial.run(i, j, mode, timing))+b"\n"
        content = b"".join(trial.files[1+(i+j) % 2])
        with dest.open("xb") as stream:
            stream.write(raw)
        port.send_value(dict(done=True, mode=mode, timing=timing, frames=len(trial.frames),
                             exchanges=trial.completed, duplicates=trial.duplicates, size=len(content),
                             content=digest(content).hex(), evidence=digest(raw).hex(), available=trial.available))


if __name__ == "__main__":
    check(len(sys.argv) == 6, "usage: rejoin_queue.py PRIMARY BACKUP MODE TIMING NEW_RECORDING")
    run(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], Path(sys.argv[5]))
