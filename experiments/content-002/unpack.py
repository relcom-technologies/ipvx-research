"""Read one bounded CONTENT-002 capture into a fresh private directory."""
import os
from pathlib import Path
import stat
import tarfile
from tempfile import TemporaryDirectory

LIMIT = 512 * 1024
BLOCK = 512


def _read(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > LIMIT:
        raise ValueError("expected a single small regular file")
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with open(path, "rb", opener=lambda name, mode: os.open(name, mode | flags)) as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError("archive replaced")
        data = stream.read(LIMIT+1)
        after = os.fstat(stream.fileno())
    if (len(data) != before.st_size or len(data) % BLOCK or after.st_size != len(data)
            or after.st_mtime_ns != before.st_mtime_ns):
        raise ValueError("changed or truncated archive")
    return data


def _records(data, limits):
    # Inspect physical headers individually. A high-level tar iterator can
    # consume extension records and stop before a second archive.
    files = {}
    pos = 0
    while limits:
        header = data[pos:pos+BLOCK]
        try:
            item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        except tarfile.HeaderError as exc:
            raise ValueError("invalid or missing capture header") from exc
        if (item.type != tarfile.REGTYPE or not 1 <= item.size <= limits.pop(item.name, 0)
                or header[:100] != item.name.encode().ljust(100, b"\0")
                or header[124:136] != b"%011o\0" % item.size
                or header[257:265] not in (tarfile.GNU_MAGIC, tarfile.POSIX_MAGIC)
                or any(header[157:257]) or any(header[345:])):
            raise ValueError("unexpected capture entry")
        start = pos+BLOCK
        end = start+item.size
        pos = end+(-item.size % BLOCK)
        if pos > len(data) or any(data[end:pos]):
            raise ValueError("bad capture body or padding")
        files[item.name] = data[start:end]
    if len(data)-pos < 2*BLOCK or any(data[pos:]):
        raise ValueError("missing terminator or extra records")
    return files


def unpack(path: Path, folder: Path, case: str, *, cold=False) -> None:
    """The caller controls the private parent and validates the payloads."""
    if case not in ("page", "cut") and not (cold and case == "bad"):
        raise ValueError("unexpected capture case")
    if os.path.lexists(folder):
        raise FileExistsError(folder)
    limits = {"report.json": 65536, "progress.jsonl": 65536}
    if cold:
        limits["boot.pcap"] = 32768
    if case != "bad":
        limits[case+".pcap"] = 262144
    if case == "page":
        limits["received.html"] = 8192
    files = _records(_read(path), limits)
    with TemporaryDirectory(dir=folder.parent) as temp:
        stage = Path(temp)
        for name, body in files.items():
            (stage/name).write_bytes(body)
        stage.rename(folder)
