"""Verify retained evidence before exporting two deterministic IXT3 archives."""

from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from judge13 import archive, digest, document


def package(rows, reader, review):
    if type(rows) is not list or not 1 <= len(rows) <= 9999:
        raise ValueError("case count")
    inputs = {"reader.md": reader, "collect13.py": (HERE/"collect13.py").read_bytes(),
              "index.md": f"""# BOOTSTRAP-013 · IXT3 reader

Verify the archive digest separately and extract into a clean directory.
Use reader.md to build a standalone program. No network or account is
needed. Use Python 3.13 on Linux or macOS with your own trusted build.

    python3 -I -S -B collect13.py ABS_IMPLEMENTATION_BINARY NEW_ABSOLUTE_RESULTS_FILE

The collector runs one fresh process per binary input, case-0001.bin
through case-{len(rows):04}.bin. Each gets PATH, the raw bytes on standard input
and ten seconds. Each result records status and the two output streams
in hex. A timeout or oversized stream records a failure instead.
Review the results file before sharing. Send only this unchanged JSON,
its printed SHA-256 digest and agreed build details to the reviewer.
Record the first results before making any changes.
""".encode()}
    expected = []
    for i, (raw, answer) in enumerate(rows, 1):
        if type(raw) is not bytes or len(raw) > 131072:
            raise ValueError("case input")
        if answer is not None and (type(answer) is not bytes or len(answer) != 37):
            raise ValueError("case result")
        inputs[f"case-{i:04}.bin"] = raw
        expected.append(dict(sha256=digest(raw), output=None if answer is None else answer.hex()))
    implementer = archive(inputs)
    answers = document(expected)
    binding = dict(implementer_sha256=digest(implementer), expected_sha256=digest(answers),
                   review_sha256=digest(review))
    guide = """# BOOTSTRAP-013 · IXT3 review

Keep this archive separate from the implementer. Verify both archive
digests independently and extract each into a clean directory. Use
your own copy of the implementer archive. Receive only the results
JSON and agreed metadata. Verify the file digest before comparison.
Never run or import the author's program.

    python3 -I -S -B judge13.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE

Use Python 3.13 on Linux or macOS. Keep the results file outside both
directories. The JSON report lists the total count, matched count and
failed case numbers including timeouts or oversized output. Exit 0 means
all cases matched. Exit 1 indicates differences. Exit 2 indicates
invalid materials or results. Keep first results
separately. Agreement alone cannot establish independent authorship.
""".encode()
    reviewer = archive({"judge13.py": (HERE/"judge13.py").read_bytes(),
                        "index.md": guide, "expected.json": answers,
                        "binding.json": document(binding)})
    return {"bootstrap-013-implementer.zip": implementer,
            "bootstrap-013-reviewer.zip": reviewer}


def export(binary, directory):
    from verify13 import verify, encode

    if not binary.is_absolute() or not stat.S_ISREG(binary.lstat().st_mode):
        raise ValueError("absolute path to the trusted Go evaluator required")
    if not directory.is_absolute() or directory.exists():
        raise ValueError("new absolute output directory required")
    report = verify(HERE/"evidence", binary, keys=set(), nonces=set())
    review = (HERE/"review.json").read_bytes()
    if encode(report) != review:
        raise ValueError("retained review mismatch")

    from cases13 import cases

    rows = cases()
    archives = package(rows, (HERE/"reader.md").read_bytes(), review)
    directory.mkdir(mode=0o700)
    for name, raw in archives.items():
        with (directory/name).open("xb") as file:
            file.write(raw)
    return dict(count=len(rows), sha256={k: digest(v) for k, v in archives.items()})


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: kit13.py ABS_GO_BINARY NEW_ABSOLUTE_DIR")
    sys.stdout.buffer.write(document(export(Path(sys.argv[1]), Path(sys.argv[2]))))
