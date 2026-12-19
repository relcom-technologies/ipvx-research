"""Copy only the seven bounded, regular files from a successful lab archive."""
from pathlib import Path
import sys
import tarfile


def unpack(archive, target):
    limits = {"attempts.jsonl": 4096, "results.json": 16384, "links.json": 65536}
    for sender in ("go", "python"):
        for fault in ("prefix7", "final"):
            limits[f"{sender}-{fault}.pcap"] = 499999
    if not archive.is_file() or archive.is_symlink() or archive.stat().st_size > 2_200_000:
        raise ValueError("archive size or type")
    files = {}
    with tarfile.open(archive, mode="r:") as source:
        for item in source:
            if (item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or item.issparse()
                    or not 0 < item.size <= limits.pop(item.name, 0)):
                raise ValueError("unexpected archive item")
            files[item.name] = source.extractfile(item).read()
    if limits:
        raise ValueError("incomplete trial")
    target.mkdir(mode=0o700)
    for name, data in files.items():
        with (target/name).open("xb") as out:
            out.write(data)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: unpack_linux.py ARCHIVE NEW_DIRECTORY")
    unpack(Path(sys.argv[1]), Path(sys.argv[2]))
