"""Interleave one local observation with authenticated processing on the fourth hop."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from local16 import CASES, issue
import run15
from run15 import TOTAL, exited, require


class Opening(run15.Opening):
    def admit(self, payload):
        paths, ends = super().admit(payload)
        self.contexts = tuple(p["context"] for p in paths)
        return paths, ends

    def provision(self, n, paths):
        return dict(super().provision(n, paths), base=self.base.hex())


class Halt(Exception):
    """The fourth relay has explicitly refused an IXB2 output."""


class Hops(run15.Hops):
    def alternate(self, n, i, side, frame):
        if i != 4 or self.observer.hold != ("ack" if side else "data"):
            return super().alternate(n, i, side, frame)
        port = self.actors[n]
        task = dict(direction=side, frame=frame.hex())
        if "ready" in self.observer.notice:
            return super().alternate(n, i, side, frame) if self.observer.released else self.again(port, task)
        answer = self.observer.barrier(port, **task)
        if answer is None:
            raise Halt
        require(answer.keys() == {"frame"}, "unexpected IXB2 response")
        return bytes.fromhex(answer["frame"])

    def again(self, port, task):
        before = self.now()
        response = port.request(**task)
        require(response.keys() == {"refused"}, "missing second refusal")
        self.observer.notice["again"] = [before, self.now(), response["refused"]]
        raise Halt


class Observe(run15.Observe):
    def __init__(self, lab, row):
        # The original loss positions are never used to terminate this run.
        super().__init__(lab, "pass")
        self.row = row
        self.hold, self.mode = row["hold"], row["mode"]
        self.contexts = lab.contexts
        lab.base = issue(lab.source, self.contexts, "base")
        self.notice = row["notice"] = dict(base=lab.base.hex(), states=[])
        self.released = None

    def barrier(self, port, **task):
        note = self.notice
        require("ready" not in note, "second barrier")
        note["sent"] = self.now()
        reply = port.request(hold=True, **task)
        require(reply.keys() == {"ready"}, "hold not reached")
        note["ready"] = reply["ready"]
        note["begin"] = self.now()
        mode = {"missed": "data", "same": "base"}.get(self.mode, self.mode)
        raw = issue(self.lab.source, self.contexts, mode)
        note["issued"] = raw.hex()
        note["observed"] = note["base"] if self.mode == "missed" else raw.hex()
        note["dispatch"] = self.now()
        result = port.request(projection=note["observed"])
        note["seen"] = self.now()
        note["decision"] = result.pop("decision")
        self.released = note["decision"]["decision"] == "RELEASE"
        require(bool(result) == self.released, "inconsistent release")
        return result or None

    def deliver(self, port, index, raw):
        if (index, self.hold) in ((4, "request"), (11, "answer")):
            return self.barrier(port, renew=raw)
        return super().deliver(port, index, raw)

    def retry(self, pair, capture):
        batch = self.event(pair)
        require(batch["op"] == "batch" and batch["lane"] == 1 and batch["first"] == 40_960
                and len(batch["frames"]) == 2, "wrong retry")
        for frame in batch["frames"]:
            try:
                forwarded = capture.route(pair, 1, 0, self.now(), frame)
            except Halt:
                require(self.hold == "data" and self.released is False, "unexpected DATA halt")
                continue
            result = self.receive(pair, 1, forwarded)
            if result["ack"]:
                try:
                    ack = capture.route(pair, 1, 1, self.now(), result["ack"])
                except Halt:
                    require(self.hold == "ack" and self.released is False, "unexpected ACK halt")
                    continue
                pair.tx.write(op="ack", lane=1, frame=ack)

    def exchange(self, pair, capture, digest):
        pair.transit.observer = self
        self.primary(pair, capture)
        if self.released is False:
            self.row["variant"] = {"request": "outbound", "answer": "inbound"}[self.hold]
            require(self.event(pair)["op"] == "expired", "expected initial expiry")
        else:
            self.retry(pair, capture)
            event = self.event(pair)
            if self.released:
                require(event["op"] == "accepted" and event["digest"] == digest
                        and self.event(pair) == {"done": True}, "replacement ACK")
            else:
                require(self.released is False and event["op"] == "unconfirmed", "unconfirmed retry")
        exited(pair.tx)
        self.timing["finished"] = self.now()
        if self.exited is None:
            require(self.read(pair)["op"] == "closed" and self.read(pair) == {"done": True},
                    "unexpected receiver outcome")
            exited(pair.rx)
            self.exited = self.now()
        self.receiver_finished(pair)
        for actor in pair.actors.values():
            before = self.now()
            response = actor.request(stop=True)
            require(response.keys() == {"stopped"}, "unexpected final report")
            self.notice["states"].append([before, self.now(), response["stopped"]])
            exited(actor)


def series(go, library, root):
    from verify16 import read

    require(all(p.is_absolute() and p.is_file() for p in (go, library)), "absolute tool paths")
    inputs = run15.public_files()
    root.mkdir(mode=0o700)
    for source, payload in inputs.items():
        run15.write_new(root/f"input-{source}", payload)
    seen = set()
    for source, hold, mode in CASES:
        case = root/f"{source}-{hold}-{mode}"
        print(case.name, flush=True)
        payload = inputs[source]
        row = dict(source=source, fault="final", variant="pass", sha256=sha256(payload).hexdigest(),
                   hold=hold, mode=mode)
        result = run15.record((go, library), case, row, payload, lambda lab: Observe(lab, row),
                              lambda: read(root, source, hold, mode, seen=seen),
                              opening=Opening, actor=HERE/"node16.py", transit=Hops)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage: run16.py ABSOLUTE_GO_PEER ABSOLUTE_C_RELAY NEW_DIRECTORY")
    series(*(Path(name) for name in sys.argv[1:]))
