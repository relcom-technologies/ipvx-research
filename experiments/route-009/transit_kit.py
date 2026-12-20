"""Build the three disjoint transit handoffs from an explicit file inventory."""
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from port_kit import REVIEW, ROOT, bounded, exercise, shared


def task():
    with ZipFile(BytesIO(exercise(clarified=True))) as z:
        files = {name: z.read(name) for name in z.namelist() if name != "SHA256SUMS.txt"}
    files["PORT.md"] = files.pop("START.md")
    files["START.md"] = bounded(HERE/"transit-exercise.md", 16384)
    return shared.archive(files)


def package(queue):
    folders = REVIEW if queue else {
        "bcp": REVIEW["bcp"],
        "experiments/route-003": "capture_reader topology",
        "experiments/route-005": "profile5 protocol",
        "experiments/route-006": "profile6",
        "experiments/route-007": "profile7",
        "experiments/route-008": "profile8",
    }
    names = [f"{folder}/{stem}.py" for folder, stems in folders.items() for stem in stems.split()]
    names.extend(("bcp/requirements.lock", "experiments/route-001/select_path.py"))
    scripts = ("transit_queue.py",) if queue else (
        "transit_review.py", "transit_verify.py", "transit-first.json")
    names.extend(f"experiments/route-009/{name}" for name in scripts)
    files = {name: bounded(ROOT/name, 262144) for name in names}
    files["START.md"] = bounded(HERE/"transit-guide.md", 16384)
    return shared.archive(files)


def build():
    return task(), package(True), package(False)


if __name__ == "__main__":
    shared_inputs = ("exercise.zip", "queue.zip", "review.zip")
    if len(sys.argv) != 2:
        sys.exit("usage: transit_kit.py NEW_DIRECTORY")
    files = dict(zip(shared_inputs, build(), strict=True))
    dest = Path(sys.argv[1])
    dest.mkdir(mode=0o700)
    for name, data in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(data)
    print(shared.manifest(files).decode("ascii"), end="")
