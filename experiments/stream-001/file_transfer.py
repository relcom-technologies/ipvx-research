"""Disk-backed STREAM-001 endpoints. Use trusted local paths and an admitted transfer.

The destination directory belongs to this process. No path is taken from a
packet. Only the complete, verified file is linked at the requested name.
An ACK is scoped to this running receiver. Crash recovery is outside this API.
"""
from hashlib import sha256
import os
from pathlib import Path
import stat
import tempfile

from transfer import CHUNK, MAX, Receiver, Sender, digest, need, valid_id


PAGE = 65536


def file_hash(file, length, *, index=False):
    """Read exactly the declared length with one page in memory."""
    total = sha256()
    pages = bytearray()
    for pos in range(0, length, PAGE):
        size = min(PAGE, length-pos)
        raw = os.pread(file.fileno(), size, pos)
        need(len(raw) == size, "short file")
        total.update(raw)
        if index:
            pages.extend(digest(raw))
    need(os.fstat(file.fileno()).st_size == length, "file size changed")
    return total.digest(), pages


class Source:
    """One cached page plus a bounded hash index to catch source mutation."""

    def __init__(self, file):
        info = os.fstat(file.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX, "source size or type")
        self.file, self.size = file, info.st_size
        self.checksum, self.pages = file_hash(file, self.size, index=True)
        self.position, self.page = None, None

    def __len__(self):
        return self.size

    def __getitem__(self, key):
        start, stop = key.start, key.stop
        need(start % CHUNK == 0 and stop == start+CHUNK and 0 <= start < self.size, "source offset")
        page, offset = divmod(start, PAGE)
        if self.position != page:
            raw = os.pread(self.file.fileno(), PAGE, page*PAGE)
            need(digest(raw) == self.pages[32*page:32*(page+1)], "source changed")
            self.position, self.page = page, raw
        return self.page[offset:offset+CHUNK]


class FileSender(Sender):
    """The caller keeps a read-only regular file open for the entire transfer."""

    def __init__(self, identity, file):
        need(valid_id(identity), "identity")
        self.data = Source(file)
        self._start(identity, self.data.checksum)

    def _chunk(self, pos):
        try:
            return super()._chunk(pos)
        except (OSError, ValueError):
            self.failed = True
            raise


class Output:
    """Private staging file for the ordered prefix. Duplicate checks read it back."""

    def __init__(self, target):
        self.target = Path(target)
        parent = self.target.parent.stat()
        need(parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700,
             "private directory required")
        self.file = tempfile.NamedTemporaryFile(dir=self.target.parent, buffering=PAGE, delete=False)
        self.length = 0

    def __len__(self):
        return self.length

    def extend(self, raw):
        need(self.file.write(raw) == len(raw), "short write")
        self.length += len(raw)

    def __getitem__(self, key):
        self.file.flush()
        return os.pread(self.file.fileno(), key.stop-key.start, key.start)

    def seal(self, checksum):
        self.file.flush()
        os.fsync(self.file.fileno())
        actual, _ = file_hash(self.file, self.length)
        need(actual == checksum, "digest mismatch")
        # No overwrite even if another local writer wins the race.
        os.link(self.file.name, self.target)
        fd = os.open(self.target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def close(self):
        if not self.file.closed:
            try:
                self.file.close()
            finally:
                Path(self.file.name).unlink(missing_ok=True)


class FileReceiver(Receiver):
    """Use as a context manager. Failure stops further records and acknowledgements."""

    def __init__(self, identity, total, checksum, *, target):
        super().__init__(identity, total, checksum)
        self._data = Output(target)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._data.close()

    def _finish(self, checksum):
        self._data.seal(checksum)

    def accept(self, raw):
        need(not self._data.file.closed, "receiver closed")
        try:
            return super().accept(raw)
        except (OSError, ValueError):
            self.failed = True
            raise

    def result(self):
        need(self.complete and not self.failed, "incomplete")
        return self._data.target
