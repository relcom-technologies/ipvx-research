"""Export signed local events from the same public observations as the two-port exercise."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from link_kit import Exercise, bounded, check, document, recorded, shared, steps
from link_verify import FrameChecks
from port_kit import exercise
from profile8 import PEER_LINKS, PROFILE, view


def instructions():
    """Only public constants, layouts and rules. No executable files or witness answers."""
    result = {"START.md": bounded(HERE/"checked-exercise.md", 16384),
              "links.md": bounded(HERE/"link-exercise.md", 16384)}
    with ZipFile(BytesIO(exercise())) as common:
        for name in ("registry.json", "parameters.json", "wire-format.json"):
            result[name] = common.read(name)
        registry = common.read("START.md").split(b"## Registry and clock\n")[1]
        registry = registry.split(b"## Events and replies")[0]
        result["registry-rules.md"] = b"# Registry and clock\n" + registry.replace(
            b"`checkpoint-example.json` supplies a\nseparate **public sample only**. Never reuse sample keys in a trial.", b"")
    policy = bounded(HERE/"port-notes.md", 16384).split(b"## Identity and direction\n")[1]
    result["policy.md"] = b"# Identity and direction\n" + policy.split(b"## Fresh values")[0]
    return result


def identifier(files, body):
    digest = sha256()
    for data in (*files.values(), body):
        digest.update(pack(">I", len(data)))
        digest.update(data)
    return digest.digest()


class SignedExercise(Exercise):
    def __init__(self):
        super().__init__()
        self.body = bytearray(PROFILE)
        self.frames = Counter()
        self.signatures = 0

    def project(self, group, folder, case, trial, used):
        roster = document(bounded(folder/"bootstrap.json", 65536))["roster"]
        self.state = view(roster)
        self.body.extend(b"".join(bytes.fromhex(key) for pair in roster for key in pair))
        super().project(group, folder, case, trial, used)

    def device(self, n, events, wires):
        observer = FrameChecks(self.state, n)
        history = list(steps(events, wires))
        check(0 < len(history) <= 1024 and history[0][1] == 0, "missing local boot")
        self.body.extend(pack(">H", len(history)))
        local = bytearray()
        for i, (at, op, peer, raw, _) in enumerate(history):
            if op < 2:
                arg = {7: 2, 13: 0}[n]
            else:
                arg = PEER_LINKS[n].index(peer)
                try:
                    frame = observer.verify(at, op, peer, raw)
                except ValueError as exc:
                    raise ValueError(f"trial {len(self.cases)} node {n} event {i}: {exc}") from exc
                self.frames[frame.kind] += 1
            event = pack(">BBH", op, arg, len(raw)) + raw
            self.body.extend(pack(">I", at) + event)
            local.extend(event)
        self.signatures += observer.signatures
        previous = len(self.payload)
        result = super().device(n, events, wires)
        check(local == self.payload[previous:], "changed two-port events")
        return result


def build():
    run, used = SignedExercise(), set()
    for group, directory, case, trial in recorded():
        run.project(group, directory, case, trial, used)
    original = document(bounded(HERE/"link-results.json", 16384))
    check(len(run.cases) == 41 and len(used) == 3444 and sum(run.frames.values()) == 3853
          and run.count() == 3989 and run.decisions[2] == 36 and run.decisions[3] == 26,
          "local coverage")
    expected = bytes(run.answers)
    decisions = dict(sorted(run.decisions.items()))
    run.control_cases()
    previous = bytes.fromhex(original["exercise"])
    check(sha256(previous + run.payload).hexdigest() == original["task_sha256"]
          and sha256(previous + run.answers).hexdigest() == original["answer_sha256"],
          "two-port exercise changed")
    files = instructions()
    token = identifier(files, run.body)
    files["task.bin"] = token + run.body
    files["answer-template.bin"] = token + b"\xff"*len(expected)
    summary = dict(schema="ROUTE-009/checked/1", exercise=token.hex(), original=previous.hex(),
                   public_keys=len(used), decisions=decisions, frames_by_kind=dict(sorted(run.frames.items())),
                   signatures=run.signatures, sources=run.cases)
    review = {"START.md": bounded(HERE/"checked-review.md", 16384),
              "expected.bin": token + expected, "sources.json": shared.encoded(summary),
              "check.py": bounded(HERE/"check_links.py", 16384)}
    return shared.archive(files), shared.archive(review)


def measured():
    packages = build()
    result = document(bounded(HERE/"checked-results.json", 16384))
    for label, blob in zip(("exercise", "review"), packages, strict=True):
        check(sha256(blob).hexdigest() == result[label + "_zip_sha256"], "changed " + label)
    return packages


if __name__ == "__main__":
    shared.write(measured)
