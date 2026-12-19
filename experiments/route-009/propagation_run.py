"""Signed BCP trial with an individual publication clock for each participant."""
from contextlib import ExitStack
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_evm import (ContractRun, PRIMARY, PROFILE, Reject, bounded, build, canonical, check, digest,
                       document, elapsed, message, payload, response, uint, views)
from propagation_cases import HOP, NODES, T, cases

EFFECTIVE = "f55b4ae63be83302959742e9cb534a2c2251fa6433af0dbc22881c2bb0204bf9"


class TimedRun(ContractRun):
    def __init__(self, stack, states, links, rights, case):
        super().__init__(stack, states["same"], links, rights)
        self.case = case
        self.update = states[case.change]
        self.installs, self.decisions = [], []
        self.read_until = 0

    def checkpoint(self, node):
        core = self.core[node]
        point = core.state.latest.checkpoint
        check(core.state.packet == self.snapshot and core.journal.db.execute(
            "SELECT key,value FROM meta").fetchall() == [("checkpoint", point.encode())],
            "packet snapshot or committed checkpoint")
        return point

    def publish_through(self, until):
        check(until >= self.read_until, "publication order")
        for us, n in self.case.updates[len(self.installs):]:
            if us > until:
                break
            core, state = self.core[n], self.update
            check(self.checkpoint(n) == self.point, "initial local checkpoint")
            state.check(PROFILE, self.point, elapsed(us)["now"])
            core.journal.checkpoint(state.latest.checkpoint, state.attestation.latest_extends_saved)
            core.state = state
            point = self.checkpoint(n)
            check(point == state.latest.checkpoint, "installation")
            self.installs.append([us, n, point.encode().hex()])
        self.read_until = until

    def record(self, us, n, action):
        check(us == self.read_until, "decision before local observations")
        self.decisions.append([us, n, self.checkpoint(n).number, action])

    def leg(self, selected, kind, msg, request, plain, us):
        packet = self.emit(selected, kind, msg, request, plain, us)
        for i, (a, b) in enumerate(zip(selected.nodes, selected.nodes[1:])):
            if i:
                packet = build.rewrap(packet.frame, *self.counter(a, b), i, self.sign[a])
            raw = self.send(a, b, packet, us, us+HOP)
            us += HOP
            self.publish_through(us)
            try:
                packet = self.receive(a, b, raw, us)
            except Reject as err:
                if err.code != "POLICY_DENIED":
                    raise
                self.record(us, b, err.code)
                return None
            if b == selected.nodes[-1]:
                check(packet.action == "DELIVER" and packet.plaintext == plain and
                      packet.disposition == ("NEW" if kind == 5 else "RECEIPT"), "application result")
                self.record(us, b, packet.disposition)
            else:
                check(packet.action == "FORWARD" and packet.plaintext is None, "transit result")
                self.record(us, b, packet.action)
        return packet

    def transmit(self, box, flow, back):
        src, dst = self.case.src, 3-self.case.src
        try:
            start = box.wake(T, up=self.up(src), now=elapsed(T)["now"], clock_trusted=True)
        except Reject as err:
            if err.code != "POLICY_DENIED":
                raise
            self.record(T, src, err.code)
            return "unsent"
        check(start is not None and start.route.nodes == self.case.path, "renewed primary")
        self.record(T, src, "START")
        msg, body = start.message, start.body
        request = digest(body)
        data = self.leg(start.route, 5, msg, request, body, T)
        if data is None:
            return "data-stop"
        when = T+8*HOP
        self.publish_through(when)
        plain = build.receipt_plaintext(src, msg, request, 2, request)
        try:
            selected = response(self.core[dst], back, data.frame.fields["path"], len(plain)+16,
                                up=self.up(dst), **elapsed(when))
        except Reject as err:
            if err.code != "NO_AUTHORIZED_ROUTE":
                raise
            self.record(when, dst, err.code)
            return "no-return"
        check(selected.nodes == self.case.path[::-1], "return path")
        self.record(when, dst, "RETURN")
        receipt = self.leg(selected, 6, msg, request, plain, when)
        if receipt is None:
            return "receipt-stop"
        check(flow.finish(T+15*HOP, receipt), "completion")
        return "confirmed"

    def finish_journals(self, result, box, flow):
        src, dst = self.case.src, 3-self.case.src
        sent = result != "unsent"
        delivered = result in ("confirmed", "receipt-stop", "no-return")
        confirmed = result == "confirmed"
        a, b = uint(src, 32), uint(dst, 32)
        msg, body = message(src, 11), payload(src, 11)
        h = digest(body)
        check(box.waiting is None and (flow.pending is not None) == (sent and not confirmed), "flow status")
        if flow.pending is not None:
            check((flow.pending.message, flow.pending.digest, flow.pending.sent, flow.pending.retry) ==
                  (msg, h, T, ()), "unexpected pending request")
        counts = [0, 0, 0]
        for n in NODES:
            core = self.core[n]
            check(self.checkpoint(n) == self.update.latest.checkpoint, "final checkpoint")
            for j, (table, expected) in enumerate((
                    ("requests", [(a, b, msg, h, body)] if sent and n == src else []),
                    ("deliveries", [(a, msg, h)] if delivered and n == dst else []),
                    ("receipts", [(a, msg, 2, digest(h), None)] if confirmed and n == src else []))):
                rows = core.journal.db.execute("SELECT * FROM "+table).fetchall()
                check(rows == expected, "final "+table)
                counts[j] += len(rows)
        return counts+[int(flow.pending is not None)]

    def measure(self):
        flow, back, box = self.prepare(self.case.src, "paired")
        self.publish_through(T)
        for route in (PRIMARY, PRIMARY[::-1]):
            self.announce(route, T)
        check(len(self.frames) == 84, "control frames")
        result = self.transmit(box, flow, back)
        self.publish_through(7_000_000)
        check(len(self.installs) == len(NODES), "missed publication")
        final = self.finish_journals(result, box, flow)
        tick, node = (16, 0) if result == "confirmed" else (len(self.decisions)-1, self.decisions[-1][1])
        kinds = [bytes.fromhex(f[4])[20] for f in self.frames[84:]]
        answer = [self.case.number, result, tick, node, kinds.count(5), kinds.count(6), *final[1:3]]
        return " ".join(map(str, answer))+"\n", final


def run(source, out):
    raw = bounded(source, 128 << 10)
    check(digest(raw).hex() == EFFECTIVE, "expected the pinned contract readings")
    states, links, rights = views(document(raw))
    out.mkdir(mode=0o700)
    (out/"effective.json").write_bytes(raw)
    with (out/"answer.txt").open("xb") as answers:
        for case in cases():
            print("starting", case.number, flush=True)
            with ExitStack() as stack:
                trial = TimedRun(stack, states, links, rights, case)
                final = None
                try:
                    line, final = trial.measure()
                finally:
                    evidence = dict(frames=trial.frames, installs=trial.installs,
                                    decisions=trial.decisions, final=final)
                    with (out/f"{case.number:03}.json").open("xb") as f:
                        f.write(canonical(evidence)+b"\n")
                answers.write(line.encode("ascii"))
                print("observed", line.rstrip(), flush=True)


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: propagation_run.py EFFECTIVE_JSON NEW_DIRECTORY")
    run(Path(sys.argv[1]), Path(sys.argv[2]))
