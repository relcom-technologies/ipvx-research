"""Package the optional two-port component task separately from its comparison."""
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import port_kit
from device_kit import shared


def build():
    with ZipFile(BytesIO(port_kit.exercise(clarified=True))) as z:
        task = {name: z.read(name) for name in (
            "NOTES.md", "registry.json", "checkpoint-example.json",
            "parameters.json", "wire-format.json")}
        task["PORT.md"] = z.read("START.md")
    task["START.md"] = (HERE / "window-exercise.md").read_bytes()
    review = {name: (HERE / name).read_bytes() for name in (
        "window_review.py", "active-window-results.json")}
    review["START.md"] = (HERE / "window-review.md").read_bytes()
    return shared.archive(task), shared.archive(review)


if __name__ == "__main__":
    shared.write(build)
