"""Export the STREAM-019 reproduction sources and reviewer tools offline."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from build19 import LOCAL, PINNED

SOURCE = "stream-019-source.zip"
REVIEW = "stream-019-review.zip"
GO_FILES = ("path19.go", "permit19.go", "group19.go", "main19.go",
            "path19_test.go", "permit19_test.go", "group19_test.go")
SHARED = ("stream-002/wire.go", "stream-002/object.go",
          "stream-002/file_source.go", "stream-018/gate18.go")


def checksum(name, data):
    return f"{sha256(data).hexdigest()}  {name}\n".encode("ascii")


def archive(files):
    sums = b"".join(checksum(name, files[name]) for name in sorted(files))
    stream = BytesIO()
    with ZipFile(stream, "w") as out:
        for name, data in sorted({**files, "SHA256SUMS.txt": sums}.items()):
            # Stored entries, a fixed timestamp and no local filesystem metadata.
            entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            out.writestr(entry, data)
    return stream.getvalue()


def read(path):
    if not path.is_file() or path.resolve() != path:
        raise ValueError(f"expected regular source file: {path.name}")
    return path.read_bytes()


def package(experiments):
    """Select source names explicitly. Ignore build products and trial results."""
    if sorted(LOCAL) != sorted(GO_FILES) or set(PINNED) != set(SHARED):
        raise ValueError("review the changed build inventory before export")
    local = experiments/"stream-019"
    inputs = {"experiments/stream-019/"+name: read(local/name)
              for name in ("plan.md", "build19.py", *GO_FILES)}
    for name in SHARED:
        data = read(experiments/name)
        if sha256(data).hexdigest() != PINNED[name]:
            raise ValueError(f"source digest mismatch: {name}")
        inputs["experiments/"+name] = data
    source = archive(inputs)
    review = {name: read(local/name) for name in ("check19.py", "test_check19.py")}
    review["source.sha256"] = checksum(SOURCE, source)
    return source, archive(review)


def export(directory):
    source, review = package(HERE.parent)
    directory.mkdir(mode=0o700)
    for name, data in ((SOURCE, source), (REVIEW, review)):
        with (directory/name).open("xb") as file:
            file.write(data)
        sys.stdout.buffer.write(checksum(name, data))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export19.py NEWDIR")
    try:
        export(Path(sys.argv[1]))
    except (OSError, ValueError) as exc:
        sys.exit(f"STREAM-019 export failed: {exc}")
