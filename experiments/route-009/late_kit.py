"""Build the delay exercise and separate trusted reviewer from named inputs."""
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import port_kit
from capture_reader import bounded
from device_kit import shared


def supplement(package, additions):
    with ZipFile(BytesIO(package)) as z:
        files = {name: z.read(name) for name in z.namelist() if name != "SHA256SUMS.txt"}
    for name, source in additions.items():
        if name in files:
            raise ValueError("unexpected duplicate input")
        files[name] = bounded(HERE/source, 65536)
    return shared.archive(files)


def build():
    task, reviewer = port_kit.build(clarified=True)
    scripts = {f"experiments/route-009/{p}": p
               for p in ("late_queue.py", "late_review.py", "late-results.json")}
    return (supplement(task, {"DELAY.md": "late-exercise.md"}),
            supplement(reviewer, {"DELAY-REVIEW.md": "late-review.md", **scripts}))


if __name__ == "__main__":
    shared.write(build)
