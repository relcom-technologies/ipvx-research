"""Load one bounded STREAM-020 capture into an existing empty lab directory."""
import lzma
import os
from pathlib import Path
import stat
import sys
import tarfile

MIB = 1024 * 1024
INPUT_LIMIT = 20 * MIB
MEMORY_LIMIT = 32 * MIB
TAR_LIMIT = 32 * MIB
NODES = (1, 2, 3, 4, 7, 13, 19, 22, 23, 24, 27, 33, 39, 42)
LIMITS = {"run.json": 65536, "report.json": 65536,
          "control.json": 2 * MIB, "control.pcap": 8 * MIB,
          **{f"node-{node}.json": 3 * MIB for node in NODES}}
BLOCK = tarfile.BLOCKSIZE


def _decode(archive):
    info = archive.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= INPUT_LIMIT:
        raise ValueError("archive size or type")
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not os.path.samestat(info, os.fstat(fd)):
            raise ValueError("archive changed")
        raw = source.read(INPUT_LIMIT + 1)
    if len(raw) != info.st_size:
        raise ValueError("archive length changed")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MEMORY_LIMIT)
    try:
        tar = decoder.decompress(raw, max_length=TAR_LIMIT + 1)
    except lzma.LZMAError as exc:
        raise ValueError("invalid or oversized XZ") from exc
    if len(tar) > TAR_LIMIT or not decoder.eof or decoder.unused_data:
        raise ValueError("incomplete, excessive or trailing XZ data")
    return memoryview(tar)


def _members(tar, limits=LIMITS):
    # Inspect each physical header. Higher-level tar iterators can hide
    # extension records or stop at a zero block before appended members.
    if len(tar) % BLOCK:
        raise ValueError("partial tar block")
    files = {}
    at = 0
    while len(files) < len(limits):
        header = bytes(tar[at:at+BLOCK])
        try:
            item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        except tarfile.HeaderError as exc:
            raise ValueError("invalid or missing tar header") from exc
        name = item.name
        if (header[257:265] not in (tarfile.POSIX_MAGIC, tarfile.GNU_MAGIC)
                or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                or header[:100] != name.encode("ascii").ljust(100, b"\0")
                or any(header[157:257]) or any(header[345:])
                or name in files or not 0 < item.size <= limits.get(name, 0)):
            raise ValueError("unexpected tar member")
        start = at + BLOCK
        end = start + item.size
        at = end + (-end % BLOCK)
        if at > len(tar) or any(tar[end:at]):
            raise ValueError("missing member bytes or invalid padding")
        files[name] = tar[start:end]
    if len(tar) - at < 2 * BLOCK or any(tar[at:]):
        raise ValueError("missing tar terminator or extra data")
    return files


def unpack(archive: Path, root: Path, *, limits=LIMITS) -> None:
    """Validate all records before writing. Never apply archive permissions."""
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("expected an empty directory")
    folder = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.listdir(folder):
            raise ValueError("expected an empty directory")
        # A caller can extend the fixed roster of flat lab files. Never
        # accept archive-supplied names, paths or extraction options.
        if not limits or any(not name or "/" in name or name in (".", "..") for name in limits):
            raise ValueError("invalid lab roster")
        files = _members(_decode(archive), limits)
        for name, data in files.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=folder)
            with os.fdopen(fd, "wb") as target:
                target.write(data)
    finally:
        os.close(folder)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: evidence20.py ARCHIVE.tar.xz EMPTY_DIRECTORY")
    try:
        unpack(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
