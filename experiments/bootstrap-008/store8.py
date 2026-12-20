"""Append-only storage for one disposable BOOTSTRAP-008 witness on Unix.

The parent directory is trusted. Checksums detect damaged records and
misplaced files. They cannot detect an owner rolling back the whole store.
"""
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import stat


_FILES = ("seed.bin", "initial.bin", "decision.bin")
_SIZES = (33, 64, 33)
_DOMAIN = b"IPvX/BOOTSTRAP-008/store\0"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _require(condition):
    if not condition:
        raise ValueError("invalid witness store or transition")


def _path(value):
    try:
        return Path(value)
    except TypeError as exc:
        raise ValueError("invalid private directory") from exc


def _record(index, payload):
    _require(type(payload) is bytes and len(payload) == _SIZES[index])
    if index == 0:
        _require(1 <= payload[0] <= 4)
    if index == 2:
        _require(payload[0] in (1, 2))
    digest = sha256(_DOMAIN + _FILES[index].encode("ascii") + b"\0" + payload)
    return payload + digest.digest()


def _check_dir(fd, path):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o700
             and os.path.samestat(info, os.stat(path, follow_symlinks=False)))


@contextmanager
def _exclusive(path):
    fd = os.open(path, _DIR_FLAGS)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        # A waiter must inspect the current directory and contents after locking.
        _check_dir(fd, path)
        yield fd
    finally:
        os.close(fd)


def _check_file(info):
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _read(fd, index, sync):
    name = _FILES[index]
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    _check_file(before)
    file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        current = os.fstat(file_fd)
        _check_file(current)
        _require(os.path.samestat(before, current))
        size = _SIZES[index]
        _require(current.st_size == size + 32)
        raw = os.read(file_fd, size + 33)
        _require(raw == _record(index, raw[:size]))
        if sync:
            os.fsync(file_fd)
        return raw[:size]
    finally:
        os.close(file_fd)


def _load(fd, *, sync=False):
    names = set(os.listdir(fd))
    _require(1 <= len(names) <= len(_FILES) and names == set(_FILES[:len(names)]))
    records = tuple(_read(fd, i, sync) for i in range(len(names)))
    if sync:
        os.fsync(fd)
    return records


def _append(fd, previous, payload):
    index = len(previous)
    raw = _record(index, payload)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    file_fd = os.open(_FILES[index], flags, 0o600, dir_fd=fd)
    try:
        _check_file(os.fstat(file_fd))
        # Never delete a partial record to permit a competing approval.
        if os.write(file_fd, raw) != len(raw):
            raise OSError("short witness record write")
        os.fsync(file_fd)
    finally:
        os.close(file_fd)
    os.fsync(fd)
    current = _load(fd)
    _require(current == previous + (payload,))
    return current


def create(path, payload: bytes):
    """Create a fresh private directory and publish only its seed record."""
    path = _path(path)
    _record(0, payload)
    os.mkdir(path, 0o700)
    with _exclusive(path) as fd:
        _require(not os.listdir(fd))
        _append(fd, (), payload)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)


class _Witness:
    def __init__(self, path, fd):
        self._path = path
        self._fd = fd
        # A previous process may have stopped between writing a complete
        # record and syncing it. Do not expose it until both syncs succeed.
        self._values = _load(fd, sync=True)

    @property
    def seed(self) -> bytes:
        return self._values[0]

    @property
    def initial(self) -> bytes | None:
        return self._values[1] if len(self._values) >= 2 else None

    @property
    def decision(self) -> bytes | None:
        return self._values[2] if len(self._values) == 3 else None

    def _approve(self, index, data):
        _require(self._fd is not None and len(self._values) == index)
        _check_dir(self._fd, self._path)
        _require(_load(self._fd) == self._values)
        self._values = _append(self._fd, self._values, data)

    def approve_initial(self, data: bytes):
        self._approve(1, data)

    def approve_decision(self, data: bytes):
        self._approve(2, data)


@contextmanager
def locked(path):
    """Exclusively inspect a valid prefix and allow each next record once."""
    path = _path(path)
    with _exclusive(path) as fd:
        store = _Witness(path, fd)
        try:
            yield store
        finally:
            store._fd = None
