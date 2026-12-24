"""Disposable BOOTSTRAP-009 witness. One journal commissioned per new key."""
import os
from pathlib import Path
import secrets
import stat
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-008")]
import journal9
import store8
from witness8 import BASE, LIMIT, digest, messages, require, verify_initial

DOMAIN = b"IPvX/BOOTSTRAP-009/anchor\0"
PIN_LIMIT = 65 + 4096 + 32


def distinct(home, journal):
    # The parents are trusted. Never lock the same directory twice.
    require(home.is_absolute() and journal.is_absolute())
    require(home == home.resolve() and journal == journal.resolve())
    require(home != journal and home not in journal.parents and journal not in home.parents)


def checked(info, directory=False):
    require(info.st_uid == os.geteuid())
    if directory:
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700)
    else:
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_nlink == 1)


def install(home, journal, slot):
    """Emit the public key only after commissioning. Never resume a partial init."""
    distinct(home, journal)
    path = os.fsencode(journal)
    require(0 < len(path) <= 4096)
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    identity = bytes([slot]) + public + secrets.token_bytes(32)
    home.mkdir(mode=0o700)
    checked(home.lstat(), True)
    journal9.create(journal, identity)
    store8.create(home/"cache", bytes([slot])+key.private_bytes_raw())
    record = identity + path
    record += digest(DOMAIN + record)
    with os.fdopen(os.open(home/"anchor", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        checked(os.fstat(file.fileno()))
        require(file.write(record) == len(record))
        file.flush()
        os.fsync(file.fileno())
    for directory in (home, home.parent):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return public


def anchor(home):
    checked(home.lstat(), True)
    require(set(os.listdir(home)) == {"anchor", "cache"})
    file = home/"anchor"
    info = file.lstat()
    checked(info)
    with os.fdopen(os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())))
        raw = stream.read(PIN_LIMIT+1)
    require(97 < len(raw) <= PIN_LIMIT and raw[-32:] == digest(DOMAIN+raw[:-32]))
    require(1 <= raw[0] <= 4)
    journal = Path(os.fsdecode(raw[65:-32]))
    distinct(home, journal)
    return raw[:65], journal


def command(args, raw, *, synced=lambda stage: None):
    """The test harness may stop the process at a durable boundary."""
    require(len(args) in (3, 4))
    op, directory, choice, *extra = args
    home = Path(directory)
    if op == "init":
        require(not raw and len(extra) == 1 and choice in ("1", "2", "3", "4"))
        return install(home, Path(extra[0]), int(choice))

    require(op in ("initial", "withdraw"))
    local, enrollment = raw[:312], raw[312:BASE]
    source = None
    if op == "initial":
        require(not extra and len(raw) == BASE and digest(local).hex() == choice)
    else:
        require(choice in ("1", "2") and len(extra) == 1 and len(raw) in (BASE+195, LIMIT))
        source = int(choice)
    initial, final = messages(local, enrollment, source)
    binding = digest(local)+digest(initial)
    if source is not None:
        verify_initial(local, initial, raw[BASE:])
        require(digest(final).hex() == extra[0])
        decision = bytes([source])+digest(final)

    identity, journal = anchor(home)
    slot, public = identity[0], identity[1:33]
    require(local[24+32*slot:56+32*slot] == public)
    # The one journal serializes even two restored homes with the same pin.
    with journal9.locked(journal, identity) as log, store8.locked(home/"cache") as mirror:
        key = Ed25519PrivateKey.from_private_bytes(mirror.seed[1:])
        require(mirror.seed[0] == slot and key.public_key().public_bytes_raw() == public)
        require(mirror.initial is None or mirror.initial == log.initial)
        require(mirror.decision is None or mirror.decision == log.decision)
        if log.initial is not None:
            require(log.initial == binding)
        if log.decision is not None:
            prior = messages(local, enrollment, log.decision[0])[1]
            require(log.decision[1:] == digest(prior))

        if source is None:
            if log.initial is None:
                log.approve_initial(binding)
        else:
            require(log.initial == binding)
            if log.decision is None:
                log.approve_decision(decision)
            require(log.decision == decision)
        synced("journal")

        # Restore the complete verified prefix, including on an initial retry.
        if mirror.initial is None:
            mirror.approve_initial(log.initial)
        if mirror.decision is None and log.decision is not None:
            mirror.approve_decision(log.decision)
        require((mirror.initial, mirror.decision) == (log.initial, log.decision))
        synced("mirror")
        return bytes([slot])+key.sign(initial if source is None else final)


def main(args):
    try:
        raw = sys.stdin.buffer.read(LIMIT+1)
        require(len(raw) <= LIMIT)
        reply = command(args, raw)
    except (OSError, InvalidSignature, ValueError, RuntimeError):
        print("REJECT", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(reply)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
