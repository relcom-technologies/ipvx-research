"""Executable decision table for the fixed INTEROP-009 histories. No port code."""
from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import sys


@dataclass
class State:
    clock: int = 0
    permits: list = field(default_factory=lambda: [4_000_000, 4_000_000])
    confirmed: int = 0
    lane: int = 0
    phase: str = "ready"
    started: int = 0

    def decide(self, event, total, digest):
        now, op = event["now"], event["op"]
        if now < self.clock or self.phase in ("stopped", "done"):
            return "STOP"
        self.clock = now
        if op == "grant":
            lane, until = event["lane"], event["until"]
            if now < self.permits[lane] < until <= min(now + 4_500_000, 190_000_000):
                self.permits[lane] = until
                return "GRANT"
            return "STOP"
        if op == "finish":
            if self.phase == "ready" and self.confirmed == total:
                self.phase = "done"
                return "DONE"
            return "STOP"

        end = min(self.confirmed + 10_240, total)
        wait, recovery = (5_000_000, 7_000_000) if end == total else (1_000_000, 2_000_000)
        elapsed = now - self.started
        if op == "timeout":
            if (self.phase == "waiting" and self.lane == 0 and
                    wait <= elapsed < recovery and now < self.permits[1]):
                self.lane, self.phase = 1, "retry"
                return "SWITCH"
            return "STOP"
        if now >= self.permits[self.lane] or self.confirmed == total:
            return "STOP"
        if op == "send":
            if self.phase == "ready":
                self.started, self.phase = now, "waiting"
                return "SEND"
            if self.phase == "retry" and elapsed < recovery:
                self.phase = "recovering"
                return "SEND"
        if op == "ack" and self.phase in ("waiting", "recovering"):
            expected = (self.lane, self.confirmed, end, digest if end == total else "")
            observed = tuple(event[k] for k in ("lane", "first", "end", "digest"))
            limit = recovery if self.phase == "recovering" else wait
            if observed == expected and elapsed < limit:
                self.confirmed, self.phase = end, "ready"
                return "ACK"
        return "STOP"

    def step(self, event, total, digest):
        code = self.decide(event, total, digest)
        if code == "STOP":
            self.phase = "stopped"
        end = min(self.confirmed + 10_240, total)
        offsets = list(range(self.confirmed, end, 1_280)) if code == "SEND" else []
        return dict(code=code, lane=self.lane, confirmed=self.confirmed, offsets=offsets)


def answer(raw):
    obj = json.loads(raw)
    answers = []
    for case in obj["cases"]:
        state = State()
        steps = [state.step(e, obj["total"], obj["sha256"]) for e in case["events"]]
        answers.append(dict(id=case["id"], steps=steps))
    return dict(cases_sha256=sha256(raw).hexdigest(), answers=answers)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: model.py CASES.json")
    print(json.dumps(answer(Path(sys.argv[1]).read_bytes()), separators=(",", ":")))
