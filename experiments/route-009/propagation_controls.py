"""Check consistency handling using copies of one successful local recording."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from propagation_review import bounded, canonical, cases, check, document, recording, views


def controls(directory):
    states, links, rights = views(document(bounded(directory/"effective.json", 128 << 10)))
    src = bounded(directory/"001.json", 192 << 10)
    case = next(cases())

    def read(raw):
        return recording(raw, case, states, links, rights, set())

    check(read(src)[2] == "confirmed", "control source")
    for item in ("install", "local", "write", "arrival", "missing", "extra"):
        copy = document(src)
        if item == "install":
            copy["installs"][0][0] += 1
        elif item == "local":
            copy["decisions"][0][2] = 1
        elif item == "write":
            copy["final"][1] = 0
        elif item == "arrival":
            copy["frames"][84][1] += 1
        elif item == "missing":
            copy["frames"].pop()
        else:
            copy["note"] = "unexpected"
        try:
            read(canonical(copy)+b"\n")
        except ValueError as err:
            print("detected", item, str(err))
        else:
            raise ValueError(f"unnoticed recording difference in {item}")


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: propagation_controls.py DIRECTORY")
    controls(Path(sys.argv[1]))
