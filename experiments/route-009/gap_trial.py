"""Exercise an unsent endpoint block with trusted local router processes."""
from contextlib import ExitStack
from dataclasses import replace
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from path_trial import Workers, check, path, placement, register_once, wiring
from rejoin_queue import Rejoin, FreshReturn, canonical, connection, digest, elapsed, message, payload, uint
from path_queue import build, response
from profile5 import Checkpoint, state_root
from gap import Outbox, Reject
from gap_review import CASES, REFRESH, SCHEMA

OFFER = 6_500_001
POLL = 6_625_000
IMAGE = "558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a"


def withdraw(state, rule):
    latest = state.latest
    grants = dict(latest.connections)
    grants[rule] = replace(grants[rule], status=2, version=2)
    root = state_root(latest.nodes, latest.edges, grants)
    previous = latest.checkpoint
    point = Checkpoint(previous.number+1, digest(previous.block_hash+root), root, elapsed(POLL)["now"])
    return replace(state, latest=replace(latest, connections=grants, checkpoint=point))


class Routers(Workers):
    def boot(self, roster):
        self.roster = roster
        super().boot(roster)

    def boot_again(self, node, at):
        self.resume(node, at, self.roster)


class Gap(Rejoin):
    def omit(self, node, at):
        check(at == 2_250_000 and self.stopped is None, "unexpected stop")
        self.channel.stop(node)
        self.stopped = node

    def journals(self, n, count):
        for src, k in ((n, count), (3-n, 1)):
            check(self.flows[src].pending is None, "receipt pending")
            data = [payload(src, index) for index in range(k)]
            check(self.files[src] == data, "reconstructed object")
            a, b = uint(src, 32), uint(3-src, 32)
            expected = [(a, b, message(src, index), digest(block), block)
                        for index, block in enumerate(data)]
            sender = self.core[src].journal.db
            receiver = self.core[3-src].journal.db
            requests = sender.execute("SELECT source,destination,message,request,plaintext FROM requests")
            deliveries = receiver.execute("SELECT source,message,request FROM deliveries")
            replies = sender.execute("SELECT source,message,phase,result,error FROM receipts")
            check(sorted(requests) == sorted(expected) and
                  sorted(deliveries) == sorted((a, m, h) for _, _, m, h, _ in expected) and
                  sorted(replies) == sorted((a, m, 2, digest(h), None) for _, _, m, h, _ in expected),
                  "application journals")

    def complete_start(self, n, start):
        flow = self.flows[n]
        msg, body = start.message, start.body
        request = digest(body)
        check((msg, body) == (message(n, 11), payload(n, 11)) and
              start.route.nodes == (self.primary if n == 1 else self.primary[::-1]) and
              (flow.pending.message, flow.pending.digest, flow.pending.sent) == (msg, request, REFRESH),
              "unexpected start")
        received = self.forward(start.route, 5, msg, request, body, REFRESH, False)
        check(received.disposition == "NEW", "duplicate write")
        self.files[n].append(received.plaintext)
        receipt = build.receipt_plaintext(n, msg, request, 2, request)
        answer = response(self.core[3-n], (connection(3-n, n), 1), received.frame.fields["path"],
                          len(receipt)+16, up=self.up(3-n), **elapsed(REFRESH))
        reply = self.forward(answer, 6, msg, request, receipt, REFRESH, False)
        check(flow.finish(REFRESH, reply), "late confirmation")
        self.completed += 1

    def prepare(self, i, j, mode):
        n = 1+(i+j) % 2
        p, s = path(3, i, n), path(23, j, n)
        flow = FreshReturn(self.core[n], 3-n, (connection(n, 3-n), 1))
        self.flows[n] = flow
        self.run_pair(i, j, mode)
        check(self.choices == [p, s, s, s], "hold observations")
        self.block(n, 8, 5_250_002, expected=self.backup)
        self.relaunch(p[4 if mode == "data" else 3])
        self.block(n, 9, 5_875_000, expected=self.backup)
        self.block(n, 10, 6_125_000, expected=self.backup)
        check(not self.availability(False), "late route gap")
        return n, flow

    def run_gap(self, i, j, mode, case):
        n, flow = self.prepare(i, j, mode)
        box = Outbox(flow)
        deadline = REFRESH + {"equal": 0, "after": -1}.get(case, 1)
        events = []

        def current(us, trusted=True):
            return dict(up=self.up(n), now=elapsed(us)["now"], clock_trusted=trusted)

        def idle(us, expected, trusted=True):
            try:
                result = box.wake(us, **current(us, trusted))
            except Reject as err:
                outcome = err.code
            else:
                check(result is None, "unexpected start")
                outcome = "waiting" if box.waiting else "empty"
            check(expected == outcome and (box.waiting is not None) == (expected == "waiting"),
                  "unexpected local outcome")
            events.append([us, outcome])

        def counters():
            return len(self.frames), self.sent.copy()

        baseline = counters()
        check(box.offer(OFFER, deadline, message(n, 11), payload(n, 11), **current(OFFER)) is None
              and box.waiting is not None, "unavailable at offer")
        events.append([OFFER, "waiting"])
        original = box.waiting
        try:
            box.offer(OFFER, deadline, message(n, 12), payload(n, 12), **current(OFFER))
        except Reject as err:
            check(err.code == "POLICY_DENIED" and box.waiting is original, "offer replaced")
        else:
            raise ValueError("occupied slot accepted")
        self.journals(n, 11)
        if case == "withdraw":
            flow.core.state = withdraw(flow.core.state, flow.connection[0])
        idle(POLL, {"withdraw": "POLICY_DENIED", "clock": "TIME_UNTRUSTED"}.get(case, "waiting"),
             case != "clock")
        self.journals(n, 11)
        check(counters() == baseline, "waiting sent traffic")
        self.announce(self.primary, REFRESH)
        self.announce(self.primary[::-1], REFRESH)
        baseline = counters()
        if case == "cancel":
            check(box.cancel(), "cancel missing request")
            events.append([REFRESH, "cancelled"])
        sent = int(case == "before")
        if sent:
            start = box.wake(REFRESH, **current(REFRESH))
            check(start is not None and box.waiting is None, "missed dispatch")
            events.append([REFRESH, "started"])
            self.complete_start(n, start)
            check(len(self.frames) == baseline[0]+14, "final exchange")
            baseline = counters()
        else:
            idle(REFRESH, "EXPIRED" if case in ("equal", "after") else "empty")
        idle(REFRESH, "empty")
        idle(7_000_000, "empty")
        check(counters() == baseline and self.completed == 12+sent
              and self.duplicates == int(mode == "receipt"), "late dispatch or incomplete exchange")
        self.journals(n, 11+sent)
        recording = dict(schema=SCHEMA, primary=i, backup=j, mode=mode, case=case,
                         roster=self.roster, frames=self.frames)
        local = dict(events=events, deadline=deadline, completed=self.completed,
                     content=digest(b"".join(self.files[n])).hex(), duplicates=self.duplicates)
        return recording, local


def run_matrix(task, wasm, out, trials, trial_class, count):
    check(digest(wasm.read_bytes()).hex() == IMAGE, "module identity")
    out.mkdir(mode=0o700)
    seen, observations = set(), {}
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for rotation, j, mode, *args in trials:
            label = "-".join((str(rotation), str(j), mode, *args))
            print("starting", label, flush=True)
            with Routers(placement(1, j, rotation), task, binary, wasm, ports=wiring(1, j)) as routers:
                with ExitStack() as stack:
                    trial = trial_class(stack, routers, 1, j)
                    register_once(seen, trial.roster)
                    capture, local = trial.run_gap(1, j, mode, *args)
                    with (out/(label+".json")).open("xb") as stream:
                        stream.write(canonical(capture)+b"\n")
                    target, = routers.resumed
                    check(not routers.stopped and routers.finish() == 4, "incomplete recovery")
                    observations[label] = dict(local, target=target, router=routers.kinds[target],
                                               clean=4, controls=digest(canonical(routers.controls)).hex())
            print("observed", label, canonical(observations[label]).decode("ascii"), flush=True)
    check(len(observations) == count and len(seen) == 84*count
          and digest(wasm.read_bytes()).hex() == IMAGE, "registrations or image")
    with (out/"local.json").open("xb") as stream:
        stream.write(canonical(observations)+b"\n")


def run(task, wasm, out):
    trials = product(range(3), (1, 2), ("data", "receipt"), CASES)
    run_matrix(task, wasm, out, trials, Gap, 72)


if __name__ == "__main__":
    check(len(sys.argv) == 4, "usage: gap_trial.py TASK ROUTER.wasm NEW_DIRECTORY")
    run(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(strict=True), Path(sys.argv[3]))
