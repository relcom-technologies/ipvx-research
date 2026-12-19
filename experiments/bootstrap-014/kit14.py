"""Export two deterministic BOOTSTRAP-014 archives using the shared collector."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent/"bootstrap-013"
sys.path[:0] = [str(HERE), str(SHARED)]
from judge13 import archive, digest, document
from judge14 import COUNT


def package(rows):
    if type(rows) is not list or len(rows) != COUNT:
        raise ValueError("wrong number of IXN4 inputs")
    manual = (HERE/"manual.md").read_bytes()
    # collect13.py binds reader.md, index.md, its own bytes and each input.
    pointer = f"Read manual.md for IXN4. Its SHA-256 is {digest(manual)}.\n"
    inputs = {
        "manual.md": manual, "reader.md": pointer.encode(),
        "collect13.py": (SHARED/"collect13.py").read_bytes(),
        "index.md": f"""# BOOTSTRAP-014 · IXN4 implementer

Check the archive digest separately and extract into a clean directory.
Check manual.md against the digest in reader.md. Use manual.md to write
your own standalone reader. Keep your build and results outside this
directory. Use Python 3.13 on Linux or macOS with your own trusted build.

    python3 -I -S -B collect13.py ABS_BUILD NEW_ABSOLUTE_RESULTS_FILE

The unchanged BOOTSTRAP-013 collector runs one fresh process per input
from case-0001.bin to case-{COUNT:04}.bin. Each gets PATH, the input on stdin
and ten seconds. The collector records exit status and output streams.
Its storage limit is 37 stdout octets. IXN4 requires exactly 33 on
success. Preserve your first results. Inspect them before sharing only
the unchanged JSON, its printed SHA-256 and agreed build details.
""".encode(),
    }
    answers = []
    for index, (raw, answer) in enumerate(rows, 1):
        if type(raw) is not bytes or len(raw) > 131072:
            raise ValueError("input type or size")
        if answer is not None and (type(answer) is not bytes or len(answer) != 33):
            raise ValueError("IXN4 answer size")
        inputs[f"case-{index:04}.bin"] = raw
        answers.append(None if answer is None else answer.hex())
    first, key = archive(inputs), document(answers)
    second = archive({
        "judge13.py": (SHARED/"judge13.py").read_bytes(),
        "judge14.py": (HERE/"judge14.py").read_bytes(),
        "expected.json": key,
        "binding.json": document(dict(implementer_sha256=digest(first), expected_sha256=digest(key))),
        "index.md": b"""# BOOTSTRAP-014 IXN4 review

Keep the reviewer archive separate. Check both ZIP digests independently
and extract each into a clean directory. Use your own trusted copies.
Request only the result JSON, its SHA-256 and agreed build details.
Verify that digest and preserve the first submission. Never execute a
participant's code. Keep results outside the extracted folders.

    python3 -I -S -B judge14.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE

Run judge14.py on Python 3.13 for Linux or macOS. The bundled judge13.py
provides shared file and ZIP helpers. The report lists the count, matched
count and failed case numbers. Exit 0 means agreement, 1 differences and
2 invalid materials. Agreement alone cannot establish authorship.
""",
    })
    return {"bootstrap-014-implementer.zip": first, "bootstrap-014-reviewer.zip": second}


def export(directory):
    if not directory.is_absolute() or directory.exists() or directory.is_symlink():
        raise ValueError("new absolute output directory required")
    from cases14 import cases
    files = package(cases())
    directory.mkdir(mode=0o700)
    for name, raw in files.items():
        with (directory/name).open("xb") as f:
            f.write(raw)
    return dict(count=COUNT, sha256={k: digest(v) for k, v in files.items()})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: kit14.py NEW_ABSOLUTE_DIR")
    sys.stdout.buffer.write(document(export(Path(sys.argv[1]))))
