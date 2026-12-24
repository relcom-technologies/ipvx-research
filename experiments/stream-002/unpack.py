"""Extract only bounded evidence files into a new directory."""
from pathlib import Path
import sys
import tarfile


def unpack(archive, target):
    limits = {"report.json": 65536, "run.json": 65536, "control.pcap": 8_000_000,
              "control.json": 1_048_576}
    for node in (1, 2, 3, 4, 7, 13, 19, 22, 23, 24, 27, 33, 39, 42):
        limits[f"node-{node}.json"] = 262144
    if not archive.is_file() or archive.is_symlink() or archive.stat().st_size > 14_000_000:
        raise ValueError("archive size or type")
    with tarfile.open(archive, mode="r:") as source:
        target.mkdir()
        for item in source:
            if not item.isfile() or not 0 < item.size <= limits.pop(item.name, 0):
                raise ValueError("unexpected archive item")
            with (target/item.name).open("xb") as out:
                out.write(source.extractfile(item).read())
    if limits:
        raise ValueError("missing trial outputs")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: unpack.py ARCHIVE NEW_DIRECTORY")
    unpack(Path(sys.argv[1]), Path(sys.argv[2]))
