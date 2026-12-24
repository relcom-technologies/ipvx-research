"""Export separate reproducible IXR2 input and review archives at HEAD."""
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-001")]
import check12
import collect12
from export_inputs import archive, snapshot, write_new


LAB = "experiments/bootstrap-012/"


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()


def digest(raw):
    return sha256(raw).hexdigest()


def package(sha, read, files, reference):
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("revision")
    revision = (sha+"\n").encode()
    manifest = files["cases.json"]
    cases_sha256 = digest(manifest)
    count = len(collect12.parse(manifest)["cases"])
    binding = dict(cases_sha256=cases_sha256, count=count)
    config = encode(binding)
    cases = collect12.manifest(manifest, config)
    names = {f"case-{i:03}.bin" for i in range(1, count+1)}
    if files.keys() != names | {"cases.json", "answer-template.json"}:
        raise ValueError("input inventory")
    for row in cases:
        data = files[f"case-{row['id']:03}.bin"]
        if len(data) > 131072 or digest(data) != row["sha256"]:
            raise ValueError("changed case")
    blank = check12.answers(files["answer-template.json"], count, cases_sha256)
    if any(row["verdict"] for row in blank):
        raise ValueError("nonempty answer template")

    start = f"""# BOOTSTRAP-012 · Implement an offline IXR2 reader

Verify the archive digest separately and check SHA256SUMS.txt. Read reader.md
and use assembly.md for the underlying records. The {count} test inputs use
synthetic registries. No account, project code, signing keys or network are
needed. Use your own trusted build for this exercise.

Feed each case-NNN.bin to a new process on standard input. Each query produces
four binary octets. On success encode all output in lowercase hex, eight
characters per query, up to 760 characters. A valid input with no queries
produces the empty string. A clean refusal gives REJECT. Fill each verdict
in answer-template.json. Preserve the case digest, identifiers and order.
Use UTF-8 JSON with no duplicate keys, at most {check12.LIMIT} bytes.

Alternatively, run the collector with standard Python 3.13 on Linux or macOS.
It allows 15 seconds per case. Provide a regular executable and a new filename.

```sh
python3 -I -S -B collect12.py /absolute/path/to/your-reader answers.json
```

Record the first answers and their digest, the archive digest, build details
and any ambiguous instructions before comparing implementations. Send only
the agreed metadata and JSON to the reviewer. Agreement on these cases
grants no licence, network admission or release approval.
"""
    inputs = archive({**files, "revision.txt": revision, "binding.json": config,
                      "reader.md": read(LAB+"reader.md"),
                      "assembly.md": read("experiments/bootstrap-009/assembly.md"),
                      "collect12.py": read(LAB+"collect12.py"), "START.md": start.encode()})
    review = encode(dict(binding, inputs_sha256=digest(inputs), expected_sha256=digest(reference)))
    check12.compare(review, reference, reference)
    guide = f"""# BOOTSTRAP-012 · Offline review

Keep this archive separate from the developer kit. Verify both archive
digests separately and check SHA256SUMS.txt. The matching developer archive
SHA-256 is {digest(inputs)}. Record the first answers and their digest before
review. Accept only the JSON file. Never run or import a submitted program.
Use standard Python 3.13 on Linux or macOS.

```sh
python3 -I -S -B check12.py /absolute/path/to/answers.json
```

Exit 0 means all {count} answers match. Exit 1 reports differences by id.
Exit 2 indicates invalid data. Retain later attempts separately. The result
does not establish who wrote the reader or prove independent deployment.
"""
    return inputs, archive({"revision.txt": revision, "binding.json": review,
                            "check12.py": read(LAB+"check12.py"), "expected.json": reference,
                            "START.md": guide.encode()})


def build():
    sha, committed = snapshot()
    read = lru_cache(maxsize=None)(committed)
    for name in ("cases12.py", "export12.py", "collect12.py", "check12.py"):
        if read(LAB+name) != (HERE/name).read_bytes():
            raise ValueError("use only committed programs")
    from cases12 import exercise
    files, reference = exercise(read)
    return package(sha, read, files, reference)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export12.py NEW_DIRECTORY")
    directory = Path(sys.argv[1])
    archives = build()
    directory.mkdir(mode=0o700)
    for name, body in zip(("inputs", "review"), archives, strict=True):
        write_new(directory/f"bootstrap-012-{name}.zip", body)
