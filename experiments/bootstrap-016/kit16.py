"""Package a reproducible public H4 exercise using the existing collector."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent/"bootstrap-013"
PREVIOUS = HERE.parent/"bootstrap-015"
sys.path.insert(0, str(HERE))
from judge16 import COUNT, NAMES, archive, digest, document, expected


IMPLEMENTER = b"""# BOOTSTRAP-016 implementer

Verify the ZIP digest separately, extract into a clean directory and
check manual.md against reader.md. Implement the binary interface in
manual.md. Keep the build and results outside the extracted directory.
Use Python 3.13 on Linux or macOS with your own trusted build.

    python3 -I -S -B collect13.py ABS_BUILD NEW_ABSOLUTE_RESULTS_FILE

Each example starts a fresh process with PATH, binary stdin and a
10-second timeout. Preserve the first results. Inspect and share the
unchanged JSON, printed SHA-256 digest and agreed build details.
These public fixtures are for offline use only.
"""

REVIEWER = b"""# BOOTSTRAP-016 reviewer

Verify both ZIP digests separately. Extract into separate clean folders.
Keep this archive private during the exercise. Verify the SHA-256 of
the unchanged results JSON. Never run another group's program.
Use Python 3.13 on Linux or macOS with results outside both folders.

    python3 -I -S -B judge16.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE

Exit 0 means all results matched. Exit 1 reports mismatches by number.
Exit 2 indicates invalid materials. The included judge13.py and
judge15.py supply shared archive and result checks. A match alone
cannot establish authorship, custody of local state or live operation.
"""


def package(rows):
    if len(rows) != COUNT:
        raise ValueError("case count")
    manual = (HERE/"manual.md").read_bytes()
    inputs = {"index.md": IMPLEMENTER, "manual.md": manual,
              "reader.md": f"Read manual.md for H4. Its SHA-256 is {digest(manual)}.\n".encode(),
              "collect13.py": (SHARED/"collect13.py").read_bytes()}
    answers = []
    for name, (raw, answer) in zip(NAMES, rows, strict=True):
        if type(raw) is not bytes or len(raw) > 131072 or type(answer) not in (bytes, type(None)):
            raise ValueError("invalid example")
        inputs[name] = raw
        value = None if answer is None else answer.hex()
        expected(value)
        answers.append(value)
    first, key = archive(inputs), document(answers)
    review = {"index.md": REVIEWER, "expected.json": key,
              "judge13.py": (SHARED/"judge13.py").read_bytes(),
              "judge15.py": (PREVIOUS/"judge15.py").read_bytes(),
              "judge16.py": (HERE/"judge16.py").read_bytes(),
              "binding.json": document(dict(implementer_sha256=digest(first), expected_sha256=digest(key)))}
    return {"bootstrap-016-implementer.zip": first, "bootstrap-016-reviewer.zip": archive(review)}


def export(directory):
    if not directory.is_absolute() or directory.exists() or directory.is_symlink():
        raise ValueError("new absolute output directory required")
    from cases16 import cases
    files = package(cases())
    directory.mkdir(mode=0o700)
    for name, raw in files.items():
        with (directory/name).open("xb") as f:
            f.write(raw)
    return dict(count=COUNT, sha256={k: digest(v) for k, v in files.items()})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: kit16.py NEW_ABSOLUTE_DIR")
    sys.stdout.buffer.write(document(export(Path(sys.argv[1]))))
