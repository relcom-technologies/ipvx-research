"""Build deterministic IXQ5 archives with separate participant and reviewer roles."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent/"bootstrap-013"
sys.path[:0] = [str(HERE), str(SHARED)]
from judge13 import archive, digest, document
from judge15 import ATTEMPTS, COUNT


IMPLEMENTER = f"""# BOOTSTRAP-015 · IXQ5 implementer

Check the archive digest separately and extract into a clean directory.
Check manual.md against the digest in reader.md. Implement the one-request
interface in manual.md. Keep the build and results outside this directory.
Use Python 3.13 on Linux or macOS with your own trusted build.

    python3 -I -S -B collect13.py ABS_BUILD NEW_ABSOLUTE_RESULTS_FILE

The shared collector runs one fresh process per example from case-0001.bin
to case-{COUNT:04}.bin. Each receives PATH, a binary input on standard input and
ten seconds. The collector records the exit status and output streams.
Its storage limit is 37 stdout octets. IXQ5 success requires one raw octet.
Preserve the first results and inspect them before sharing the unchanged
JSON, its printed SHA-256 digest and agreed build details with the reviewer.
"""

REVIEWER = """# BOOTSTRAP-015 · IXQ5 reviewer

Keep the reviewer archive separate. Verify both ZIP digests independently
and extract your own copies into separate clean directories. Preserve the
first submission and verify its SHA-256. Request only the unchanged JSON,
digest and agreed build details. Never execute another team's program.

    python3 -I -S -B judge15.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE

Use Python 3.13 on Linux or macOS. Leave result files outside both folders.
The bundled judge13.py supplies shared file and archive functions. Exit 0
means all cases matched, 1 indicates differences and 2 means invalid
materials. The JSON report lists the count, matched count and failed case
numbers. Agreement alone cannot establish authorship or retry behavior.
"""


def package(rows):
    if type(rows) is not list or len(rows) != COUNT:
        raise ValueError("case count")
    manual = (HERE/"manual.md").read_bytes()
    # The unmodified collector binds reader.md directly to the result file.
    inputs = {"index.md": IMPLEMENTER.encode(), "manual.md": manual,
              "reader.md": f"Read manual.md for IXQ5. Its SHA-256 is {digest(manual)}.\n".encode(),
              "collect13.py": (SHARED/"collect13.py").read_bytes()}
    answers = []
    for i, (raw, answer) in enumerate(rows, 1):
        if type(raw) is not bytes or len(raw) > 131072:
            raise ValueError("input type or size")
        if answer is not None and (type(answer) is not bytes or answer not in ATTEMPTS):
            raise ValueError("expected attempt")
        inputs[f"case-{i:04}.bin"] = raw
        answers.append(None if answer is None else answer.hex())
    first, key = archive(inputs), document(answers)
    second = archive({"judge13.py": (SHARED/"judge13.py").read_bytes(),
                      "judge15.py": (HERE/"judge15.py").read_bytes(),
                      "index.md": REVIEWER.encode(), "expected.json": key,
                      "binding.json": document(dict(implementer_sha256=digest(first),
                                                    expected_sha256=digest(key)))})
    return {"bootstrap-015-implementer.zip": first, "bootstrap-015-reviewer.zip": second}


def export(directory):
    if not directory.is_absolute() or directory.exists() or directory.is_symlink():
        raise ValueError("new absolute output directory required")
    from cases15 import cases
    files = package(cases())
    directory.mkdir(mode=0o700)
    for name, raw in files.items():
        with (directory/name).open("xb") as f:
            f.write(raw)
    return dict(count=COUNT, sha256={k: digest(v) for k, v in files.items()})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: kit15.py NEW_ABSOLUTE_DIR")
    sys.stdout.buffer.write(document(export(Path(sys.argv[1]))))
