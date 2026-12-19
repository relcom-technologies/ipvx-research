"""Signed offline trials of a late receipt crossing a different request."""
from contextlib import ExitStack
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_evm import (BACKUP, PRIMARY, PROFILE, ContractRun, Reject, bounded, build,
                       canonical, check, digest, document, elapsed, payload, response,
                       uint, views)
from grant_evm_review import EFFECTIVE
from settlement import Reports
from settlement_cases import POLL, T, UPDATE, cases


class Pair(ContractRun):
    def __init__(self, stack, states, links, rights, case):
        super().__init__(stack, states["same"], links, rights)
        self.case = case
        self.src, self.dst = case.src, 3-case.src
        reverse = "reverse" if self.src == 1 else "forward"
        self.latest = states[reverse if case.withdraw else "enroll"]
        self.body = payload(self.src, 11)
        self.request = digest(self.body)
        self.waiting = {}
        self.writes, self.arrivals, self.answers, self.inputs = [], [], [], []
        self.evidence = dict(frames=self.frames, writes=self.writes,
                             arrivals=self.arrivals, answers=self.answers)

    def record(self, delta, op, msg=None):
        active, states = self.reports.snapshot()
        label = {None: "-", self.case.identifier("X"): "X", self.case.identifier("Y"): "Y"}
        fields = [self.case.number, delta, label[active]]
        for row in states + (("EMPTY", "-", "-"),)*(2-len(states)):
            fields.extend(row)
        self.answers.append(" ".join(map(str, fields))+"\n")
        ident = "-" if msg is None else msg.hex()
        self.inputs.append(f"{self.case.number} {delta} {op} {ident}\n")

    def exchange(self, name, branch, at, reply, due, phase, retry=False):
        now = T+at
        msg = self.case.identifier(name)
        self.reports.tick(now)
        context = dict(up=self.up(self.src), now=elapsed(now)["now"], clock_trusted=True)
        if retry:
            route = self.flow.retry(now, **context)
        else:
            if name == "X":
                start = self.box.wake(now, **context)
            else:
                start = self.box.offer(now, now+1, msg, self.body, **context)
            check(start is not None and (start.message, start.body) == (msg, self.body), "start")
            self.reports.started()
            route = start.route
        self.record(at, "RETRY" if retry else "START", msg)
        check(route.nodes == self.case.nodes(branch), "selected branch")
        got = self.forward(route, 5, msg, self.request, self.body, now, False)
        check(got.disposition == ("DUPLICATE" if retry else "NEW"), "delivery disposition")
        if got.disposition == "NEW":
            self.writes.append([got.frame.fields["message"].hex(), got.plaintext.hex()])
        else:
            check(self.writes == [[msg.hex(), got.plaintext.hex()]], "retry content")
        self.queue_reply(got, name, branch, reply, due, phase)

    def queue_reply(self, data, name, branch, delta, due, phase):
        us = T+delta
        msg = data.frame.fields["message"]
        h = data.frame.fields["request_hash"]
        plain = build.receipt_plaintext(self.src, msg, h, phase, h if phase == 2 else b"")
        route = response(self.core[self.dst], self.back, data.frame.fields["path"], len(plain)+16,
                         up=self.up(self.dst), **elapsed(us))
        check(route.nodes == self.case.nodes(branch)[::-1], "reply path")
        packet = self.emit(route, 6, msg, h, plain, us)
        for i, (a, b) in enumerate(zip(route.nodes, route.nodes[1:])):
            if i:
                packet = build.rewrap(packet.frame, *self.counter(a, b), i, self.sign[a])
            if b == self.src:
                raw = self.send(a, b, packet, us, -1 if due < 0 else T+due)
                if due >= 0:
                    check(due not in self.waiting and due > delta, "queue schedule")
                    self.waiting[due] = (name, branch, phase, plain, a, raw)
                return
            packet = self.receive(a, b, self.send(a, b, packet, us), us)
            check(packet.action == "FORWARD" and packet.plaintext is None, "receipt relay")

    def install(self):
        core = self.core[self.src]
        state = self.latest
        state.check(PROFILE, self.point, elapsed(T+UPDATE)["now"])
        core.journal.checkpoint(state.latest.checkpoint, state.attestation.latest_extends_saved)
        core.state = state
        point = core.journal.db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        check(point == (state.latest.checkpoint.encode(),), "local update")
        self.evidence["install"] = [T+UPDATE, self.src, point[0].hex()]

    def arrive(self, delta):
        name, branch, phase, plain, peer, raw = self.waiting.pop(delta)
        us = T+delta
        self.reports.tick(us)
        before = (self.flow.pending, self.flow.avoid, self.flow.until, self.flow.confirmed_issue)
        try:
            got = self.receive(peer, self.src, raw, us)
        except Reject as err:
            if err.code != "POLICY_DENIED":
                raise
            action = err.code
        else:
            check(got.plaintext == plain and got.frame.fields["message"] == self.case.identifier(name),
                  "receipt content")
            action = got.disposition
            self.reports.receipt(us, got)
            self.record(delta, "ACCEPTED" if phase == 1 else "COMPLETED", got.frame.fields["message"])
        if name == "X" and delta > 2_000_000:
            check(before == (self.flow.pending, self.flow.avoid, self.flow.until, self.flow.confirmed_issue),
                  "late receipt changed transmission state")
        self.arrivals.append([delta, name, branch, phase, action])

    def audit(self):
        check(len(self.frames) == 140 and not self.waiting and self.flow.pending is None
              and self.box.waiting is None, "unfinished work")
        a, b = uint(self.src, 32), uint(self.dst, 32)
        ids = [self.case.identifier(n) for n in "XY"]
        check(self.writes == [[msg.hex(), self.body.hex()] for msg in ids], "application writes")
        phases = {}
        for _, name, _, phase, action in self.arrivals:
            if action == "RECEIPT":
                phases[name] = max(phase, phases.get(name, 0))
        requests = [(a, b, m, self.request, self.body) for m in ids]
        deliveries = [(a, m, self.request) for m in ids]
        receipts = [(a, self.case.identifier(n), p, digest(self.request if p == 2 else b""), None)
                    for n, p in phases.items()]
        for n, core in self.core.items():
            for table, owner, expected in (("requests", self.src, requests),
                                           ("deliveries", self.dst, deliveries),
                                           ("receipts", self.src, receipts)):
                rows = core.journal.db.execute("SELECT * FROM "+table).fetchall()
                check(sorted(rows) == (sorted(expected) if owner == n else []), "final "+table)
        check(self.arrivals == list(self.case.arrivals()), "receipt schedule")

    def measure(self):
        self.flow, self.back, self.box = self.prepare(self.src, "paired")
        self.reports = Reports(self.flow)
        for path in (PRIMARY, PRIMARY[::-1], BACKUP, BACKUP[::-1]):
            self.announce(path, T)
        self.exchange("X", "P", 0, 100_000, self.case.p, self.case.phase)
        self.exchange("X", "B", 1_000_000, 1_100_000, self.case.b, 2, retry=True)
        for delta in POLL:
            if delta == UPDATE:
                self.exchange("Y", self.case.y, 2_100_000, 2_150_000, 2_500_000, 2)
                self.install()
            if delta in self.waiting:
                self.arrive(delta)
            self.reports.tick(T+delta)
            self.record(delta, "TICK")
        self.audit()


def run(source, out):
    raw = bounded(source, 128 << 10)
    check(digest(raw).hex() == EFFECTIVE, "expected pinned readings")
    states, links, rights = views(document(raw))
    out.mkdir(mode=0o700)
    (out/"effective.json").write_bytes(raw)
    with (out/"events.txt").open("xb") as inputs, (out/"answer.txt").open("xb") as answers:
        for case in cases():
            print("starting", case.number, flush=True)
            with ExitStack() as stack:
                trial = Pair(stack, states, links, rights, case)
                try:
                    trial.measure()
                finally:
                    with (out/f"{case.number:03}.json").open("xb") as f:
                        f.write(canonical(trial.evidence)+b"\n")
                inputs.write("".join(trial.inputs).encode("ascii"))
                answers.write("".join(trial.answers).encode("ascii"))


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: settlement_run.py EFFECTIVE_JSON NEW_DIRECTORY")
    run(Path(sys.argv[1]), Path(sys.argv[2]))
