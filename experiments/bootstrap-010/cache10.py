"""Two local processes share only a pair of public IXU2 frames on disk.

The caller supplies trusted pins afresh on each invocation. Rechecking the
lab transcript establishes its contents, not freshness at the recipient.
"""
from contextlib import closing
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-003"))
from provision import parse
from bootstrap import Pins, Port, digest, require
from link_record import accept, encode, keys
from network import EPOCH

# BOOTSTRAP-003 pins and fixed IXU2 records with four and three votes.
PINS, FIRST, NEXT = 312, 1003, 939


def _check(local, holder, pair):
    pins = parse(local)
    trust = Pins(pins.profile, 0, pins.start, pins.witnesses)
    require(len(pair) == FIRST+NEXT, "pair size")
    with tempfile.TemporaryDirectory() as work, closing(
            Port(Path(work)/"tip", trust, provision=True)) as port:
        for height, raw, now in ((1, pair[:FIRST], EPOCH), (2, pair[FIRST:], EPOCH+4)):
            bundle = accept(port, holder, raw, now=now, trusted=True, namespace=pins.namespace)
            head = port.current(now=now, trusted=True)
            require((head.height, head.timestamp) == (height, now), "checkpoint")
            state = bundle["registry"]
            require((state["withdrawn"] is None) == (height == 1), "withdrawal")
            require(tuple(digest(keys(row)) for row in state["registrations"]) == pins.devices,
                    "device pins")
        return encode(7-holder, bundle)


def _read(directory):
    folder = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open("pair.bin", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        with os.fdopen(fd, "rb") as stream:
            require(stat.S_ISREG(os.fstat(fd).st_mode), "cache file")
            return stream.read(FIRST+NEXT+1)
    finally:
        os.close(folder)


def _worker(operation, directory, holder):
    require(holder in (3, 4), "holder")
    raw = sys.stdin.buffer.read(PINS+FIRST+NEXT+1)
    if operation == "seed":
        pair = raw[PINS:]
        _check(raw[:PINS], holder, pair)
        directory.mkdir(mode=0o700)
        with (directory/"pair.bin").open("xb") as stream:
            stream.write(pair)
        return b""
    require(operation == "recover", "operation")
    return _check(raw, holder, _read(directory))


def _call(operation, directory, local, holder, payload=b""):
    require(type(holder) is int and holder in (3, 4), "holder")
    require(type(local) is bytes and len(local) == PINS, "pins")
    proc = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve(),
                           operation, directory, str(holder)], input=local+payload,
                          capture_output=True, timeout=20, env={})
    require(proc.returncode == 0 and not proc.stderr and
            len(proc.stdout) == (NEXT if operation == "recover" else 0), "cache "+operation)
    return proc.stdout


def seed(directory: Path, local: bytes, holder: int, initial: bytes, update: bytes) -> None:
    require(type(initial) is bytes and len(initial) == FIRST and
            type(update) is bytes and len(update) == NEXT, "frame sizes")
    _call("seed", directory, local, holder, initial+update)


def recover(directory: Path, local: bytes, target: int) -> bytes:
    require(type(target) is int and target in (3, 4), "target")
    return _call("recover", directory, local, 7-target)


if __name__ == "__main__":
    try:
        op, path, slot = sys.argv[1:]
        sys.stdout.buffer.write(_worker(op, Path(path), int(slot)))
    except (ValueError, OSError):
        sys.exit("REJECT")
