"""Generate the supplier and reviewer inputs from audited Ethernet trials."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit9 import CASES, read
from device_kit import Exercise, shared
from profile8 import check


class Observed(Exercise):
    @property
    def _slots(self):
        # Expose the wrapped candidate's state to the unchanged-state check.
        return self.slots._slots


def build():
    record = json.loads((HERE/"ethernet-results.json").read_bytes())
    trial = Observed()
    used, sources = set(), []
    for case, expected in zip(CASES, record["trials"], strict=True):
        first = len(trial.steps)//35
        result = read(HERE/"ethernet", case, used, attempts_factory=trial.reset)
        check(result == expected, "different Ethernet trial")
        last = len(trial.steps)//35
        refused, = [i for i in range(first, last) if trial.answers[133*i] == 0]
        check(trial.steps[35*refused] == 2 and refused > first and
              trial.answers[133*refused+1:133*(refused+1)] ==
              trial.answers[133*(refused-1)+1:133*refused], "late check changed slots")
        sources.append(dict(case=case, start=first, end=last, refused=refused,
                            archive_sha256=result["archive_sha256"]))
    check(len(used) == record["public_keys"] == 84*len(CASES), "distinct registrations")
    instructions = (HERE/"device-exercise.md").read_bytes()
    identity = sha256(instructions + trial.steps).digest()
    task = {"START.md": instructions, "task.bin": identity + trial.steps,
            "answer-template.bin": identity + b"\xff"*len(trial.answers)}
    review = {"START.md": (HERE/"ethernet-review.md").read_bytes(),
              "check.py": (HERE/"check_device.py").read_bytes(),
              "expected.bin": identity + trial.answers,
              "sources.json": shared.encoded(dict(exercise=identity.hex(), sources=sources))}
    return shared.archive(task), shared.archive(review)


if __name__ == "__main__":
    shared.write(build)
