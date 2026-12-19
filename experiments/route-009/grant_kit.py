"""Standalone data review for the update matrix and effective-contract runs."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rejoin_kit import bounded, package, path_kit, shared


def review():
    files = path_kit.contents(package(False))
    files["START.md"] = bounded(HERE/"grant-tools.md", 16384)
    for name in ("gap_review.py", "grant_review.py", "grant_series.py", "grant-first.json",
                 "grant_updates.py", "grant_contracts.py", "grant_evm_review.py"):
        files["experiments/route-009/"+name] = bounded(HERE/name, 16384)
    return shared.archive(files)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: grant_kit.py NEW_ARCHIVE")
    data = review()
    dest = Path(sys.argv[1])
    with dest.open("xb") as stream:
        stream.write(data)
    print(shared.manifest({dest.name: data}).decode("ascii"), end="")
