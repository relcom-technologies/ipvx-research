"""Separate public inputs, answer key and trusted recording reader."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rejoin_kit import bounded, package, path_kit, shared
from propagation_cases import inputs
from propagation_review import INPUT, ANSWER, check, digest


def build():
    cases = inputs()
    first = bounded(HERE/"propagation-first.txt", 16384)
    check(digest(cases).hex() == INPUT and digest(first).hex() == ANSWER, "exercise binding")
    task = {"START.md": bounded(HERE/"propagation-exercise.md", 16384), "cases.txt": cases}
    instructions = bounded(HERE/"propagation-tools.md", 16384)
    review = {"START.md": instructions, "expected.txt": first}
    prefix = "experiments/route-009/"
    files = {k: v for k, v in path_kit.contents(package(False)).items()
             if not k.startswith(prefix) or k == prefix+"transit_review.py"}
    for name in ("grant_updates.py", "grant_contracts.py", "grant_evm_review.py",
                 "propagation_cases.py", "propagation_wire.py", "propagation_review.py",
                 "propagation-first.json"):
        files[prefix+name] = bounded(HERE/name, 16384)
    files["START.md"] = instructions
    return {"exercise.zip": shared.archive(task), "review.zip": shared.archive(review),
            "reader.zip": shared.archive(files)}


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: propagation_kit.py NEW_DIRECTORY")
    files = build()
    dest = Path(sys.argv[1])
    dest.mkdir(mode=0o700)
    for name, data in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(data)
    print(shared.manifest(files).decode("ascii"), end="")
