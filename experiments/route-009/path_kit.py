"""Keep the manufacturer exercise separate from both optional offline tools."""
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import transit_kit
from port_kit import ROOT, bounded, shared


def contents(blob):
    with ZipFile(BytesIO(blob)) as archive:
        return {k: archive.read(k) for k in archive.namelist() if k != "SHA256SUMS.txt"}


def task():
    files = contents(transit_kit.task())
    files["START.md"] = bounded(HERE/"path-exercise.md", 16384)
    return shared.archive(files)


def package(queue):
    files = contents(transit_kit.package(queue))
    files["START.md"] = bounded(HERE/"path-tools.md", 16384)
    if queue:
        files["experiments/route-004/retry.py"] = bounded(ROOT/"experiments/route-004/retry.py", 65536)
        scripts = ("path_queue.py",)
    else:
        for old in ("transit_verify.py", "transit-first.json"):
            del files["experiments/route-009/"+old]
        scripts = ("path_review.py", "path_verify.py", "path-first.json",
                   "return_review.py", "return_verify.py", "return-first.json")
    for name in scripts:
        files["experiments/route-009/"+name] = bounded(HERE/name, 65536)
    return shared.archive(files)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: path_kit.py NEW_DIRECTORY")
    dest = Path(sys.argv[1])
    files = {"exercise.zip": task(), "queue.zip": package(True), "review.zip": package(False)}
    dest.mkdir(mode=0o700)
    for name, data in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(data)
    print(shared.manifest(files).decode("ascii"), end="")
