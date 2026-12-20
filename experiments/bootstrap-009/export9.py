"""Create separate, reproducible input and reviewer archives from committed bytes."""
from functools import lru_cache
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-001")]
import check9
import collect9
from cases9 import LAB, check, corpus, digest, exercise
from export_inputs import archive, snapshot, write_new


def build():
    sha, committed = snapshot()
    read = lru_cache(maxsize=None)(committed)
    for name in ("cases9.py", "export9.py", "collect9.py", "check9.py", "assembly.md"):
        check(read(LAB+name) == (HERE/name).read_bytes(), "use the committed programs and manual")
    files, reference = exercise(corpus(read))
    check(digest(files["cases.json"]) == check9.REQUESTS == collect9.CASES, "case inventory")
    check(digest(reference) == check9.EXPECTED and reference == read(LAB+"expected.json"), "reference")
    revision = (sha+"\n").encode()
    guide = f"""# BOOTSTRAP-009 · Offline assembler exercise

Read assembly.md. Implement the program from that contract. No login,
network connection, private key or reference implementation is needed.
All inputs are test data. Authenticate the archive digest separately.
Check SHA256SUMS.txt. The SHA-256 of cases.json is {check9.REQUESTS}.

For each of 92 entries in cases.json run your own executable with the
source as its sole argument and case-NNN.bin as binary stdin (NNN is the
three-digit id). Start with an empty state each time. Include each id in
order in answers.json using answer-template.json. For success use code
ACCEPT and capture equal to the 64 lowercase hex characters of SHA-256
of the entire binary stdout. For failure use REJECT and an empty capture.
Return only UTF-8 JSON, at most 65,536 bytes, with no extra or duplicate
keys. Preserve the first answer and its digest, your build version and
the input archive digest before inspecting other work.

Optionally use Python 3.13 and the supplied data collector with your own
trusted implementation. It runs the specified executable locally.

```sh
python3 -I -S -B collect9.py /absolute/path/to/your-program answers.json
```

Share only answers and build metadata agreed with the reviewer. Passing
does not confer admission, a licence, or approval of any standard.
"""
    inputs = archive({**files, "revision.txt": revision, "assembly.md": read(LAB+"assembly.md"),
                      "collect9.py": read(LAB+"collect9.py"), "START.md": guide.encode()})
    guide = f"""# BOOTSTRAP-009 · Reviewer

Keep this archive separate from the implementer. Verify both inventories
and authenticate the archives separately. Use the matching input ZIP
with SHA-256 {digest(inputs)}. Preserve the first answers.json and
record its digest, the build environment and the input revision.

Compare only the submitted JSON, never execute a submitted program.

```sh
python3 -I -S -B check9.py /absolute/path/to/answers.json
```

Use Python 3.13 offline. Exit 0 means 92 matches, 1 means different
results, and 2 means invalid input. Record later attempts separately.
This checks output digests and refusals. It cannot certify provenance.
"""
    reviewer = archive({"revision.txt": revision, "check9.py": read(LAB+"check9.py"),
                        "expected.json": reference, "START.md": guide.encode()})
    return inputs, reviewer


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export9.py NEW_DIRECTORY")
    directory = Path(sys.argv[1])
    archives = build()
    directory.mkdir(mode=0o700)
    for name, body in zip(("inputs", "review"), archives, strict=True):
        write_new(directory/f"bootstrap-009-{name}.zip", body)
