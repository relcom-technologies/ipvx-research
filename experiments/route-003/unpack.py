"""Extract only regular, bounded ROUTE-003 evidence into a new directory."""
from pathlib import Path
import sys
import tarfile


def unpack(archive, target):
    limits = {"report.json": 65536, "decisions.json": 1048576, "transfer.pcap": 600000}
    if archive.stat().st_size > 2_000_000:
        raise ValueError("archive size")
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
