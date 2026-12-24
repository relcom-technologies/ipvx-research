"""Extract only the bounded flat files of a ROUTE-005 capture."""
from pathlib import Path
import sys
import tarfile


def unpack(archive, target, *, partial=False):
    limits = {"report.json": 65536, "bootstrap.json": 65536, "frames.pcap": 16 << 20}
    limits.update({f"node-{node}.json": 1 << 20 for node in range(1, 43)})
    minimum = 0 if partial else 1
    if partial:
        limits["partial.bin"] = 16 << 20
    if archive.is_symlink() or not archive.is_file() or not 0 < archive.stat().st_size <= 80 << 20:
        raise ValueError("archive size or type")
    with archive.open("rb") as stream, tarfile.open(fileobj=stream, mode="r:") as source:
        entries = []
        for item in source:
            if (item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or item.sparse is not None
                    or item.offset_data != item.offset + 512 or item.name not in limits
                    or not minimum <= item.size <= limits.pop(item.name)):
                raise ValueError("unexpected archive item")
            entries.append(item)
        stream.seek(source.offset)
        if not entries or len(stream.read(1024)) != 1024:
            raise ValueError("empty or incomplete archive")
        stream.seek(source.offset)
        if any(any(block) for block in iter(lambda: stream.read(65536), b"")):
            raise ValueError("unexpected trailing data")
        if not partial and limits:
            raise ValueError("missing trial outputs")
        target.mkdir(mode=0o700)
        for item in entries:
            with source.extractfile(item) as f, (target/item.name).open("xb") as out:
                data = f.read(item.size)
                if len(data) != item.size:
                    raise ValueError("truncated evidence")
                out.write(data)


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "--partial"):
        sys.exit("usage: unpack.py ARCHIVE NEW_DIRECTORY [--partial]")
    unpack(Path(sys.argv[1]), Path(sys.argv[2]), partial=len(sys.argv) == 4)
