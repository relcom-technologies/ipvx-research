"""Produce a pair of reproducible offline distributions from the checked-out revision."""
from functools import lru_cache
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-001")]
import check10
import collect10
from cases10 import LAB, check, corpus, digest, exercise
from export_inputs import archive, snapshot, write_new


def build():
    sha, committed = snapshot()
    read = lru_cache(maxsize=None)(committed)
    for path in [LAB+n for n in ("cases10.py", "export10.py", "collect10.py", "check10.py",
                                  "reader.md")] + ["experiments/bootstrap-009/cases9.py"]:
        check(read(path) == (HERE.parents[1]/path).read_bytes(), "use only committed programs")
    files, reference = exercise(corpus(read))
    check(digest(files["cases.json"]) == check10.REQUESTS == collect10.REQUESTS, "cases")
    check(digest(reference) == check10.EXPECTED and reference == read(LAB+"expected.json"), "key")
    revision = (sha+"\n").encode()
    guide = f"""# BOOTSTRAP-010 · Build a relay reader

Verify the archive digest separately and check SHA256SUMS.txt. The SHA-256
of cases.json is {check10.REQUESTS}. Start with reader.md and use assembly.md
for the byte layouts. Implement your own offline reader. It needs no account,
network, signing key or project code. These are artificial test registries.

For each id in cases.json, supply case-NNN.bin with the three-digit id to
a fresh invocation. Return four output octets as eight lowercase hex digits
or REJECT for a clean refusal. Fill in answer-template.json without changing
the order, ids, case digest or keys. Use UTF-8, no duplicate keys and at
most 32768 bytes. Alternatively use Python 3.13 to collect your own output.

```sh
python3 -I -S -B collect10.py /absolute/path/to/your-reader answers.json
```

Record your first answers and their digest, the input archive digest, your
build details and any ambiguous text before consulting another implementation.
Share only the agreed metadata and JSON with the reviewer. Passing this lab
exercise grants no licence, network admission or release approval.
"""
    inputs = archive({**files, "revision.txt": revision, "reader.md": read(LAB+"reader.md"),
                      "assembly.md": read("experiments/bootstrap-009/assembly.md"),
                      "collect10.py": read(LAB+"collect10.py"), "START.md": guide.encode()})
    guide = f"""# BOOTSTRAP-010 · Offline reviewer

Keep the key separate until the first response has been recorded. Confirm
both archive digests separately. The matching developer archive SHA-256 is
{digest(inputs)}. Check SHA256SUMS.txt. Record the first answers and their
digest before review. Compare JSON only, never execute a submitted program.
Run with standard Python 3.13 on Linux or macOS.

```sh
python3 -I -S -B check10.py /absolute/path/to/answers.json
```

Exit 0 means 176 matches, 1 indicates differences and 2 means invalid input.
Retain subsequent attempts separately. A match establishes agreement on
these public inputs only. It cannot certify who wrote the reader.
"""
    return inputs, archive({"revision.txt": revision, "check10.py": read(LAB+"check10.py"),
                            "expected.json": reference, "START.md": guide.encode()})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export10.py NEW_DIRECTORY")
    directory = Path(sys.argv[1])
    archives = build()
    directory.mkdir(mode=0o700)
    for name, body in zip(("inputs", "review"), archives, strict=True):
        write_new(directory/f"bootstrap-010-{name}.zip", body)
