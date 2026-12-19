"""Check the evidence reader on changed copies of a retained trial."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from settlement_review import bounded, canonical, cases, check, document, recording, views


def controls(directory):
    states, links, rights = views(document(bounded(directory/"effective.json", 128 << 10)))
    src = bounded(directory/"059.json", 320 << 10)
    case = list(cases())[58]

    def read(raw):
        return recording(raw, case, states, links, rights, set())

    _, arrivals, _, answers = read(src)
    check(arrivals[1] == [2_400_000, "X", "P", 1, "RECEIPT"], "expected older acceptance")
    index = answers.index("59 2400000 Y COMPLETED late late WAIT - -\n")
    for item in ("install", "write", "arrival", "id", "active", "timing", "missing", "extra"):
        copy = document(src)
        if item == "install":
            copy["install"][0] += 1
        elif item == "write":
            copy["writes"].append(copy["writes"][0])
        elif item == "arrival":
            copy["frames"][-1][1] += 1
        elif item == "id":
            copy["arrivals"][1][1] = "Y"
        elif item == "active":
            copy["answers"][index] = answers[index].replace(" Y ", " - ")
        elif item == "timing":
            copy["answers"][index] = answers[index].replace("late late", "ok late")
        elif item == "missing":
            copy["frames"].pop()
        else:
            copy["other"] = 0
        try:
            read(canonical(copy)+b"\n")
        except ValueError as err:
            print("detected", item, str(err))
        else:
            raise ValueError(f"unnoticed recording difference in {item}")


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: settlement_controls.py DIRECTORY")
    controls(Path(sys.argv[1]))
