"""Three fixed allowlists from one committed revision. No caller-supplied key paths."""
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
PREFIX = "experiments/bootstrap-007/"
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-001")]
import check7
from exercise7 import generate
from rehearse import digest, MASKS
from export_inputs import archive, snapshot, write_new

PROGRAMS = ("checkpoint.go", "private.go", "main.go", "public.go",
            "checkpoint_test.go", "private_test.go", "public_test.go", "go.mod",
            "portable7.py", "rehearse.py", "review.json", "manual.md")
PUBLIC = ("local.bin", "source.txt", "roster.bin", "enroll.bin", "votes.bin", "boot.pcap")


def build():
    sha, read = snapshot()
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("revision")
    for name in ("check7.py", "export7.py", "exercise7.py", "rehearse.py", "manual.md", "review.json"):
        if (HERE/name).read_bytes() != read(PREFIX+name):
            raise ValueError("use the committed programs and data")
    public = {}
    for s in (1, 2):
        for m in MASKS:
            for n in PUBLIC:
                suffix = f"evidence/{s}-{m}/{n}"
                body = read(PREFIX+suffix)
                if (HERE/suffix).read_bytes() != body:
                    raise ValueError("use the committed public records")
                public[PREFIX+suffix] = body
    inputs, expected, _ = generate()
    if digest(inputs["requests.json"]) != check7.REQUESTS or digest(expected) != check7.EXPECTED:
        raise ValueError("wrong exercise")
    if read(PREFIX+"expected.json") != expected:
        raise ValueError("wrong reference")
    revision = (sha+"\n").encode()
    exercise = archive({**inputs, "revision.txt": revision})
    guide = f"""# BOOTSTRAP-007 reviewer

Keep the first submission and its SHA-256 before opening this kit.
Check SHA256SUMS.txt in each extracted archive. Compare the input ZIP
SHA-256 with {digest(exercise)} and the requests.json digest with
{check7.REQUESTS}. The inventories are unsigned. The reviewer must
authenticate the originals separately.

Use Python 3.13 offline. Compare a JSON file only, never a submitted program.

```sh
python3 -I -S -B check7.py /absolute/path/to/answers.json
```

Exit 0 means all 44 answers matched. Exit 1 reports the differing fields
by case. Exit 2 indicates invalid data or usage. Record retries separately.
Equality only measures the submitted decisions and public byte digests.
"""
    review = archive({"revision.txt": revision, "START.md": guide.encode(),
                      "check7.py": read(PREFIX+"check7.py"), "expected.json": expected})
    old = "experiments/bootstrap-003/examples.json"
    guide = read(PREFIX+"operator.md").replace(b"](", b"](experiments/bootstrap-007/")
    files = {"START.md": guide, "revision.txt": revision, old: read(old)}
    for name in PROGRAMS:
        files[PREFIX+name] = read(PREFIX+name)
    profile = read(PREFIX+"profile.md").decode()
    files[PREFIX+"profile.md"] = re.sub(r"\]\(\.\./[^)]+\)", "](manual.md)", profile).encode()
    return exercise, review, archive({**files, **public})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export7.py NEW_DIRECTORY")
    directory = Path(sys.argv[1])
    archives = build()
    directory.mkdir(mode=0o700)
    for name, body in zip(("inputs", "review", "operators"), archives, strict=True):
        write_new(directory/f"bootstrap-007-{name}.zip", body)
