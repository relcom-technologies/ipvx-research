"""Two data-only archives for the bounded ROUTE-009 endpoint decision."""
from hashlib import sha256
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from port_kit import ROOT, bounded, shared
from profile8 import check


def cases():
    rows = []
    for src, end, a, b, c in product((1, 2), (6750001, 6750000, 6749999), *("NRDUHC",)*3):
        rows.append(f"{src} {end} 6500001 O 6500001 B 6625000 {a} 6750000 {b} 6750000 {c}"
                    " 6750000 R 7000000 R 7000000 C")
    for src, t, age, delta, op in product((1, 2), (0, 3500000, 9750000), (1, 2, 127, 250000),
                                          (-1, 0, 1), "NRDUHC"):
        u = t+age+delta
        if u <= 10000000:
            rows.append(f"{src} {t+age} {t} O {u} {op} {u} R {u} C")
    for src in (1, 2):
        rows.append(f"{src} 3 2 O 2 R 2 B 3 B 4 C 4 R")
    check(len(set(rows)) == len(rows) == 1718, "trial inventory")
    return ("\n".join(rows)+"\n").encode("ascii")


def build(dest):
    instructions = bounded(HERE/"slot-exercise.md", 8192)
    check(sha256(instructions).hexdigest() ==
          "8a2376ef140b528a58200e535ff4b4b29a0751c374e58d316e98397e99156d02", "exercise identity")
    inputs = cases()
    with tempfile.TemporaryDirectory() as work:
        source, answer = Path(work)/"cases.txt", Path(work)/"answer.txt"
        source.write_bytes(inputs)
        subprocess.run([sys.executable, "-IB", HERE/"slot_reference.py", ROOT, source, answer],
                       timeout=60, check=True)
        reference = bounded(answer, 256 << 10)
    check(sha256(reference).hexdigest() ==
          "6ce98c0af20030b7470d14728556be06a43ca72b2b344b94643dd5846ea06eed", "first answer")
    files = {"exercise.zip": shared.archive({"START.md": instructions, "cases.txt": inputs}),
             "review.zip": shared.archive({"START.md": bounded(HERE/"slot-review.md", 8192),
                                           "expected.txt": reference})}
    dest.mkdir(mode=0o700)
    for name, blob in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(blob)
    print(shared.manifest(files).decode("ascii"), end="")


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: slot_kit.py NEW_DIRECTORY")
    build(Path(sys.argv[1]))
