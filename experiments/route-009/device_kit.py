"""Export operations on verified attempts, with disjoint supplier and reviewer inputs."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from attempts import Attempts, SupersededAttempt
from capture_replay import replay
from profile8 import HERE8, MODES, check

# Use the same deterministic inventory and output layout as ROUTE-006.
spec = spec_from_file_location("handoff6", HERE.parent / "route-006/handoff.py")
shared = module_from_spec(spec)
spec.loader.exec_module(shared)

REPLIES = {"challenge": 2, "confirm": 3}


class Exercise:
    """Observe calls at the public slot boundary, including the state after refusal."""

    def __init__(self):
        self.steps = bytearray()
        self.answers = bytearray()

    def record(self, operation, port, reply, binding, ok):
        check(len(binding) == 32, "binding width")
        self.steps.extend(bytes((operation, port, reply)) + binding)
        self.answers.append(int(ok))
        for value in self.slots._slots.values():
            if value is None:
                self.answers.extend(bytes(33))
            else:
                kind, token = value
                self.answers.extend(bytes([REPLIES[kind]]) + token)
        self.answers.extend(bytes(33 * (4 - len(self.ports))))

    def reset(self, peers):
        self.ports = {peer: i for i, peer in enumerate(peers)}
        check(1 <= len(self.ports) <= 4, "unsupported port count")
        self.slots = Attempts(self.ports)
        self.record(0, len(self.ports), 0, bytes(32), True)
        return self

    def apply(self, operation, peer, reply, binding):
        method = {1: self.slots.start, 2: self.slots.require, 3: self.slots.complete}[operation]
        ok = False
        try:
            method(peer, reply, binding)
            ok = True
        finally:
            self.record(operation, self.ports.get(peer, 255), REPLIES[reply], binding, ok)

    def start(self, *args):
        self.apply(1, *args)

    def require(self, *args):
        self.apply(2, *args)

    def complete(self, *args):
        self.apply(3, *args)

    def examples(self):
        suite = json.loads((HERE / "vectors.json").read_bytes())
        for case in suite["cases"]:
            self.reset(suite["ports"])
            for step in case["steps"]:
                op = {"start": 1, "check": 2, "complete": 3}[step["op"]]
                binding = sha256(step["binding"].encode("ascii")).digest()
                try:
                    self.apply(op, step["port"], step["reply"], binding)
                    ok = True
                except (KeyError, SupersededAttempt):
                    ok = False
                check(ok is step["ok"], "published vector changed")


def build():
    trial = Exercise()
    trial.examples()
    # Full-width equality and port reassignment are observable even when
    # the application has no wire packet or wall clock.
    trial.reset(range(4))
    trial.start(3, "confirm", bytes(32))
    try:
        trial.require(3, "confirm", bytes(31) + b"\x01")
    except SupersededAttempt:
        pass
    else:
        raise ValueError("the final binding byte must participate")
    trial.require(3, "confirm", bytes(32))
    trial.reset(range(1))
    trial.start(0, "challenge", bytes(range(32)))
    trial.reset(range(1))
    results = json.loads((HERE / "replay.json").read_bytes())
    sources = []
    for mode in MODES:
        start = len(trial.steps) // 35
        check(replay(mode, attempts_factory=trial.reset) == results[mode], "changed replay")
        report = HERE8 / "evidence" / mode / "report.json"
        sources.append(dict(mode=mode, start=start, end=len(trial.steps) // 35,
                            report_sha256=sha256(report.read_bytes()).hexdigest()))
    instructions = (HERE / "device-exercise.md").read_bytes()
    identity = sha256(instructions + trial.steps).digest()
    task = {"START.md": instructions, "task.bin": identity + trial.steps,
            "answer-template.bin": identity + b"\xff" * len(trial.answers)}
    review = {"START.md": (HERE / "device-review.md").read_bytes(),
              "check.py": (HERE / "check_device.py").read_bytes(),
              "expected.bin": identity + trial.answers,
              "sources.json": shared.encoded(dict(exercise=identity.hex(), sources=sources))}
    return shared.archive(task), shared.archive(review)


if __name__ == "__main__":
    shared.write(build)
