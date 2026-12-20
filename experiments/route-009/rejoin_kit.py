"""Three separately reproducible handoffs for the offline recovery exercise."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import path_kit
from port_kit import bounded, shared


def task():
    files = path_kit.contents(path_kit.task())
    files["PATHS.md"] = files.pop("START.md")
    files["START.md"] = bounded(HERE/"rejoin-exercise.md", 16384)
    return shared.archive(files)


def package(queue):
    files = path_kit.contents(path_kit.package(queue))
    files["START.md"] = bounded(HERE/"rejoin-tools.md", 16384)
    prefix = "experiments/route-009/"
    if queue:
        names = ("rejoin_queue.py", "fresh_return.py")
    else:
        for name in ("path_verify.py", "path-first.json", "return_review.py", "return_verify.py",
                     "return-first.json"):
            del files[prefix+name]
        names = ("rejoin_review.py", "rejoin_series.py")
    for name in names:
        files[prefix+name] = bounded(HERE/name, 65536)
    return shared.archive(files)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: rejoin_kit.py NEW_DIRECTORY")
    dest = Path(sys.argv[1])
    files = {"exercise.zip": task(), "queue.zip": package(True), "review.zip": package(False)}
    dest.mkdir(mode=0o700)
    for name, data in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(data)
    print(shared.manifest(files).decode("ascii"), end="")
