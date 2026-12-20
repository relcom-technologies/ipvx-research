"""Disposable BOOTSTRAP-013 suppliers for sequential local trials.

The driver simulates the head and interval for each observation. The four
processes isolate signing keys only. They share a host and do not measure time.
"""

import os
from contextlib import ExitStack
from pathlib import Path
import select
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


_DOMAIN = b"IPvX/BOOTSTRAP-013/time\x00"
_REQUEST_SIZE = 69
_BODY = struct.Struct(">BB32sHH")
_SLOTS = range(1, 5)


def _check32(value):
    if type(value) is not bytes or len(value) != 32 or not any(value):
        raise ValueError("expected a nonzero 32-byte value")


def _body(profile, request, slot, height, identity, low, high):
    if (type(request) is not bytes or len(request) != _REQUEST_SIZE
            or request[:36] != b"IQT3" + profile or request[36] not in (3, 4)):
        raise ValueError("invalid time request")
    _check32(request[37:])
    _check32(identity)
    if (any(type(n) is not int for n in (slot, height, low, high))
            or slot not in _SLOTS or not 1 <= height <= 8
            or not 0 <= low <= high <= 30000 or high - low > 100):
        raise ValueError("invalid observation")
    return _BODY.pack(slot, height, identity, low, high)


def _serve(slot, profile):
    _check32(profile)
    if slot not in _SLOTS:
        raise ValueError("invalid supplier")
    key = Ed25519PrivateKey.generate()
    out = sys.stdout.buffer
    out.write(key.public_key().public_bytes_raw())
    out.flush()
    # A pipe record contains a complete request and the proposed 38-byte body.
    # An invalid or partial record ends the trial without issuing a signature.
    while record := sys.stdin.buffer.read(_REQUEST_SIZE + _BODY.size):
        request = record[:_REQUEST_SIZE]
        fields = _BODY.unpack(record[_REQUEST_SIZE:])
        if fields[0] != slot:
            raise ValueError("wrong supplier")
        body = _body(profile, request, *fields)
        out.write(body + key.sign(_DOMAIN + request + body))
        out.flush()


def _read(process, size):
    result = bytearray()
    while len(result) < size:
        # Bound worker stalls independently of all simulated time values.
        if not select.select([process.stdout], [], [], 10)[0]:
            raise TimeoutError("supplier did not reply")
        chunk = os.read(process.stdout.fileno(), size - len(result))
        if not chunk:
            raise RuntimeError("supplier stopped")
        result.extend(chunk)
    return bytes(result)


def _stop(process):
    try:
        process.stdin.close()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    finally:
        process.stdout.close()


class Sources:
    """Run one process per slot and expose their public keys in slot order."""

    def __init__(self, profile: bytes):
        _check32(profile)
        self._profile = profile
        self._processes = {}
        self._stack = ExitStack()
        self.keys = b""

    def __enter__(self):
        if self._processes:
            raise RuntimeError("suppliers already active")
        self.keys = b""
        try:
            for slot in _SLOTS:
                process = subprocess.Popen(
                    [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                     str(slot), self._profile.hex()],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, bufsize=0, env={},
                )
                self._stack.callback(_stop, process)
                self._processes[slot] = process
            keys = [_read(p, 32) for p in self._processes.values()]
            if len(set(keys)) != 4 or bytes(32) in keys:
                raise RuntimeError("invalid supplier keys")
            self.keys = b"".join(keys)
            return self
        except BaseException:
            self._close()
            raise

    def _close(self):
        self._processes.clear()
        self._stack.close()

    def __exit__(self, *exc):
        self._close()

    def answer(self, slot: int, request: bytes, height: int, identity: bytes,
               low: int, high: int) -> bytes:
        if not self._processes:
            raise RuntimeError("suppliers inactive")
        body = _body(self._profile, request, slot, height, identity, low, high)
        process = self._processes[slot]
        try:
            record = request + body
            if process.stdin.write(record) != len(record):
                raise RuntimeError("short supplier write")
            reply = _read(process, _BODY.size + 64)
            if reply[:_BODY.size] != body:
                raise RuntimeError("unexpected supplier response")
            return reply
        except BaseException:
            self._close()
            raise


if __name__ == "__main__":
    try:
        _, index, public_profile = sys.argv
        _serve(int(index), bytes.fromhex(public_profile))
    except (ValueError, struct.error, BrokenPipeError):
        sys.exit(1)
