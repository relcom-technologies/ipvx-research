"""Two disjoint routes and one outstanding logical block per endpoint."""
from contextlib import ExitStack
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"route-004")]
import router_port as port
from transit_queue import Channel, Transit
from profile8 import canonical, check, connection, elapsed, message, path, payload
from bcp import build
from bcp.wire import digest, uint
from retry import Flow, response
from select_path import choose


SCHEMA = "IPvX/ROUTE-009/paths/1"
MODES = ("steady", "data", "receipt")


def wiring(i, j):
    return {nodes[pos]: (nodes[pos-1], nodes[pos+1])
            for nodes in (path(3, i), path(23, j)) for pos in (3, 4)}


class TwoPaths(Transit):
    def __init__(self, stack, channel, i, j):
        self.primary, self.backup = path(3, i), path(23, j)
        super().__init__(stack, channel, nodes=self.primary+self.backup[1:-1])
        self.flows = {n: Flow(self.core[n], 3-n, (connection(n, 3-n), 1)) for n in (1, 2)}
        self.files = {1: [], 2: []}
        self.completed = self.duplicates = 0
        self.stopped = None

    def establish(self):
        for nodes in (self.primary, self.backup):
            a, b, c, d, e, f, g, h = nodes
            for src, dst in ((b, a), (b, c), (c, d), (d, e), (g, f), (g, h)):
                if nodes == self.backup and dst in (1, 2):
                    continue
                hello = self.begin(src, dst, 100000, 100000)
                self.complete(src, dst, hello, 100000, False)
        for src, dst in ((self.backup[1], 1), (self.backup[6], 2),
                         (self.primary[5], self.primary[4]), (self.backup[5], self.backup[4])):
            hello = self.begin(src, dst, 1250000, 1250000)
            self.complete(src, dst, hello, 1250000, False)
        check(all(self.channel.ready.values()), "incomplete startup")
        for nodes in (self.primary, self.primary[::-1], self.backup, self.backup[::-1]):
            self.announce(nodes, 1500000)

    def up(self, n):
        # The flow sees both local sessions regardless of an interior loss.
        return {peer: {sid} for (local, peer), sid in self.sessions.items() if local == n}

    def omit(self, node, at):
        check(node in self.channel.public and self.stopped is None, "stop target")
        port.send_value(dict(op="stop", node=node, us=at))
        check(port.line(64) == b"true\n", "controller did not confirm stop")
        self.stopped = node

    def forward(self, selected, kind, msg, request, plain, at, omit):
        packet = self.emit(selected, kind, msg, request, plain, at)
        for index, (a, b) in enumerate(zip(selected.nodes, selected.nodes[1:])):
            if index and a in self.core:
                check(packet.action == "FORWARD" and packet.plaintext is None, "relay decision")
                packet = build.rewrap(packet.frame, *self.counter(a, b), index, self.sign[a])
            stop = (omit and index == 3) or b == self.stopped
            raw = self.send(a, b, packet, at, -1 if stop else None)
            if stop:
                if b != self.stopped:
                    self.omit(b, at)
                return None
            packet = self.receive(a, b, raw, at)
        check(packet.action == "DELIVER" and packet.plaintext == plain, "endpoint content")
        return packet

    def block(self, n, index, at, *, loss=None, retry=False, expected=None):
        flow = self.flows[n]
        body, msg = payload(n, index), message(n, index)
        request = digest(body)
        context = dict(now=elapsed(at)["now"], clock_trusted=True, up=self.up(n))
        check(len(context["up"]) == 2, "first hop unavailable")
        if retry:
            selected = flow.retry(at, **context)
        else:
            selected = flow.initial(at, len(body)+16, **context)
            flow.start(at, selected.nodes, msg, body)
        check(flow.pending.message == msg and flow.pending.digest == request, "logical request")
        if expected is None:
            expected = self.backup if retry or flow.avoid else self.primary
        check(selected.nodes == (expected if n == 1 else expected[::-1]), "endpoint route")
        received = self.forward(selected, 5, msg, request, body, at, loss == "data")
        if received is None:
            return
        if received.disposition == "NEW":
            check(index == len(self.files[n]), "out-of-order write")
            self.files[n].append(received.plaintext)
        else:
            check(retry and received.disposition == "DUPLICATE"
                  and self.files[n][index] == received.plaintext, "unexpected duplicate")
            self.duplicates += 1
        receipt = build.receipt_plaintext(n, msg, request, 2, request)
        answer = response(self.core[3-n], (connection(3-n, n), 1), received.frame.fields["path"],
                          len(receipt)+16, up=self.up(3-n), **elapsed(at))
        reply = self.forward(answer, 6, msg, request, receipt, at, loss == "receipt")
        if reply is not None:
            check(flow.finish(at, reply), "late confirmation")
            self.completed += 1

    def run_pair(self, i, j, mode):
        self.establish()
        for src in (1, 2):
            self.block(src, 0, 2000000)
        origin = 1 + (i+j) % 2
        self.block(origin, 1, 2250000, loss=mode)
        # Observe ordinary selection independently of the flow's single retry.
        n = origin
        preferred = choose(self.core[n], destination=3-n, connection=(connection(n, 3-n), 1),
                           up=self.up(n), traffic=0, size=224, **elapsed(3250000))
        self.choices = [preferred.nodes]
        # Drive the timer from pending work only. The failure label does
        # not enter the flow, route cache, registry or first-hop status.
        if self.flows[origin].pending is not None:
            self.block(origin, 1, 3250000, retry=True)
        for index in range(2, 8):
            self.block(origin, index, 3250000+(index-1)*125000)
        check(all(flow.pending is None for flow in self.flows.values()) and self.completed == 9
              and self.duplicates == int(mode == "receipt"), "delivery totals")
        for src in (1, 2):
            count = 8 if src == origin else 1
            check(self.files[src] == [payload(src, index) for index in range(count)], "object bytes")
            db = self.core[src].journal.db
            stored = db.execute("SELECT source,message,phase,result,error FROM receipts").fetchall()
            check(set(stored) == {(uint(src, 32), message(src, k), 2, digest(digest(payload(src, k))), None)
                                  for k in range(count)}, "receipt journal")
            other = self.core[3-src].journal.db
            deliveries = other.execute("SELECT source,message,request FROM deliveries").fetchall()
            check(set(deliveries) == {(uint(src, 32), message(src, k), digest(payload(src, k)))
                                     for k in range(count)}, "delivery journal")
        # No packet is sent by these last three local selection calls.
        for us in (5249999, 5250000, 5250001):
            pick = self.flows[origin].initial(us, 224, now=elapsed(us)["now"],
                                              clock_trusted=True, up=self.up(origin))
            self.choices.append(pick.nodes)
        return dict(schema=SCHEMA, primary=i, backup=j, mode=mode, roster=self.roster, frames=self.frames)


def run(i, j, mode, dest):
    check(i in range(6) and j in range(6) and mode in MODES, "trial parameters")
    check(not dest.exists() and not dest.is_symlink(), "new recording required")
    with ExitStack() as stack:
        channel = Channel(wiring(i, j), SCHEMA)
        trial = TwoPaths(stack, channel, i, j)
        raw = canonical(trial.run_pair(i, j, mode))+b"\n"
        content = b"".join(trial.files[1+(i+j)%2])
        with dest.open("xb") as stream:
            stream.write(raw)
        port.send_value(dict(done=True, mode=mode, frames=len(trial.frames), exchanges=trial.completed,
                             duplicates=trial.duplicates, size=len(content), content=digest(content).hex(),
                             evidence=digest(raw).hex(), choices=trial.choices))


if __name__ == "__main__":
    check(len(sys.argv) == 5, "usage: path_queue.py PRIMARY BACKUP MODE NEW_RECORDING")
    run(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], Path(sys.argv[4]))
