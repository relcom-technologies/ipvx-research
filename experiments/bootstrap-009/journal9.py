"""Local BOOTSTRAP-009 journal for one commissioned test witness.

A 0700 directory contains a nonempty prefix of three 0600 regular files:

    0  identity.bin   slot (1..4) || public key (32) || commissioning token (32)
    1  initial.bin    SHA256(IXP3) || SHA256(initial signing message)
    2  decision.bin   source (1..2) || SHA256(successor signing message)

Each record consists of b"IXJ9", the zero-based index and payload length
(one unsigned byte each), the previous record's trailing digest (32 zero
bytes for record 0), the indicated payload, then SHA256 of the domain
b"IPvX/BOOTSTRAP-009/journal\0" followed by all preceding bytes of this
record. The witness verifies the actual messages and approvals.

Trust the parent directories and one surviving journal per identity.
Links and checksums detect misplaced or damaged records. No file format
here detects a dishonest writer or rollback to another complete prefix.
"""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import sys

# Share the Unix directory lock, inode, ownership and permission checks.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bootstrap-008"))
from store8 import _check_dir, _check_file, _exclusive, _path

_NAMES = ("identity.bin", "initial.bin", "decision.bin")
_SIZES = (65, 64, 33)
_DOMAIN = b"IPvX/BOOTSTRAP-009/journal\0"
_HEADER = 4 + 2 + 32


def _require(ok):
    if not ok:
        raise ValueError("invalid witness journal or transition")


def _record(prefix, payload):
    index = len(prefix)
    _require(index < len(_NAMES) and type(payload) is bytes and len(payload) == _SIZES[index])
    if index == 0:
        _require(1 <= payload[0] <= 4)
    if index == 2:
        _require(payload[0] in (1, 2))
    previous = prefix[-1][-32:] if prefix else bytes(32)
    raw = b"IXJ9" + bytes((index, len(payload))) + previous + payload
    return raw + sha256(_DOMAIN + raw).digest()


def _load(fd, *, sync=False):
    names = set(os.listdir(fd))
    _require(1 <= len(names) <= len(_NAMES) and names == set(_NAMES[:len(names)]))
    records = []
    for index, name in enumerate(_NAMES[:len(names)]):
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        _check_file(before)
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            current = os.fstat(handle)
            _check_file(current)
            size = _HEADER + _SIZES[index] + 32
            _require(os.path.samestat(before, current) and current.st_size == size)
            raw = os.read(handle, size + 1)
            _require(raw == _record(records, raw[_HEADER:-32]))
            records.append(raw)
            if sync:
                os.fsync(handle)
        finally:
            os.close(handle)
    if sync:
        os.fsync(fd)
    return tuple(records)


def _append(fd, records, payload):
    raw = _record(records, payload)
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL
    handle = os.open(_NAMES[len(records)], flags, 0o600, dir_fd=fd)
    try:
        _check_file(os.fstat(handle))
        # Never discard a partial record to permit a competing approval.
        if os.write(handle, raw) != len(raw):
            raise OSError("short journal write")
        os.fsync(handle)
    finally:
        os.close(handle)
    os.fsync(fd)
    result = _load(fd)
    _require(result == records + (raw,))
    return result


def create(path, identity: bytes) -> None:
    """Commission once, before publishing the public key."""
    path = _path(path)
    _record((), identity)
    os.mkdir(path, 0o700)
    with _exclusive(path) as fd:
        _require(not os.listdir(fd))
        _append(fd, (), identity)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)


class _Journal:
    def __init__(self, path, fd, records):
        self._path = path
        self._fd = fd
        self._records = records

    @property
    def initial(self) -> bytes | None:
        return self._records[1][_HEADER:-32] if len(self._records) >= 2 else None

    @property
    def decision(self) -> bytes | None:
        return self._records[2][_HEADER:-32] if len(self._records) == 3 else None

    def _approve(self, index, payload):
        _require(self._fd is not None and len(self._records) == index)
        _check_dir(self._fd, self._path)
        _require(_load(self._fd) == self._records)
        self._records = _append(self._fd, self._records, payload)

    def approve_initial(self, binding: bytes) -> None:
        self._approve(1, binding)

    def approve_decision(self, decision: bytes) -> None:
        self._approve(2, decision)


@contextmanager
def locked(path, identity: bytes):
    """Hold the journal lock through local reconciliation and signing."""
    path = _path(path)
    expected = _record((), identity)
    with _exclusive(path) as fd:
        # A previous process may have exited after writing a complete file
        # but before syncing its data or directory entry.
        records = _load(fd, sync=True)
        _require(records[0] == expected)
        journal = _Journal(path, fd, records)
        try:
            yield journal
        finally:
            journal._fd = None
