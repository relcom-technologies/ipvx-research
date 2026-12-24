"""Disposable local witnesses. No times or directions are bound at enrollment.

The lab operator authorizes one input at a time. A worker reconstructs the
requested statement from that input and the complete certified history. Its
own votes survive worker exits. The parent directory and clock input are
trusted. This does not address rollback by the storage owner or consensus.
"""
import os
from pathlib import Path
from secrets import token_bytes
import stat
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-009"))
from relay9 import _initial, enroll, messages, provision
import store8
from bootstrap import BODY, DOMAIN, Pins, digest, require, validate
from link_record import challenge, encode
from network import EPOCH, PEERS, commitment, registry


BOUND = 312+1176
MASKS = (15, 14, 13, 11, 7, 14, 13, 11)
MAX_REQUEST = BOUND+2*8+425+6*361
LABEL = b"IPvX/BOOTSTRAP-012/local\0"


def _context(bound):
    require(len(bound) == BOUND, "binding length")
    local, enrollment = bound[:312], bound[312:]
    p = provision.parse(local)
    first, _ = messages(local, enrollment, None)  # includes the enrollment checks
    root = BODY.unpack_from(first, len(DOMAIN))[-1]
    rows = [[enrollment[i-128:i-96].hex(), enrollment[i-96:i-64].hex()]
            for i in range(294, 1177, 294)]
    return p, first, root, rows


def _proposal(context, raw):
    """Each elapsed/selector pair except the last carries its signed record."""
    p, first, root, rows = context
    trust = Pins(p.profile, 0, p.start, p.witnesses)
    prior, withdrawn, previous = p.start, 0, 0
    votes = {n: b"" for n in PEERS}
    for height, mask in enumerate(MASKS, 1):
        require(len(raw) >= 2, "missing request")
        elapsed, selector = raw[:2]
        raw = raw[2:]
        if height <= 2:
            require((elapsed, selector) == (3*(height-1), 0), "initial steps")
        else:
            require(1 <= elapsed-previous <= 5 and elapsed <= 21, "elapsed time")
            require(selector in (0, 1, 2) and (not withdrawn or selector == withdrawn),
                    "withdrawal")
        state = registry(rows, [selector, 3-selector] if selector else None)
        body = BODY.pack(b"IXB1", p.profile, height, EPOCH+elapsed, prior,
                         commitment(state), p.namespace, root)
        message = DOMAIN+body
        require(height != 1 or message == first, "first body")
        slots = [n for n in PEERS if mask & (1 << (n-1))]
        for n in slots:
            votes[n] += digest(LABEL+bytes([n])+message)
        if not raw:
            return mask, message, state, {n: votes[n] for n in slots}
        length = BODY.size+1+64*len(slots)
        cert, raw = raw[:length], raw[length:]
        require(cert.startswith(body+bytes([mask])), "history")
        prior = validate(trust, cert).identity
        previous, withdrawn = elapsed, selector
    raise ValueError("too many heights")


def _approve(path, expected):
    """Under the seed lock, persist this slot's next vote or confirm a retry."""
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= 8*32 and info.st_size % 32 == 0, "vote log")
        old = os.read(fd, 8*32+1)
        require(len(old) == info.st_size, "short vote log")
        if old == expected[:-32]:
            require(os.write(fd, expected[-32:]) == 32, "short vote")
        else:
            require(old.startswith(expected), "conflicting or missing vote")
        # Also sync on retry after a writer may have exited before fsync.
        os.fsync(fd)
    finally:
        os.close(fd)


def _worker(operation, home, slot, raw):
    require(slot in PEERS, "slot")
    path, log = home/str(slot), home/f"votes-{slot}"
    if operation == "init":
        require(not raw, "init")
        key = Ed25519PrivateKey.generate()
        # store8.create also syncs the parent after creating the seed directory.
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        store8.create(path, bytes([slot])+key.private_bytes_raw())
        return key.public_key().public_bytes_raw()

    require((operation == "bind" and len(raw) == BOUND) or
            (operation == "vote" and BOUND+2 <= len(raw) <= MAX_REQUEST), "request")
    bound = raw[:BOUND]
    context = _context(bound)
    p, first, _, _ = context
    binding = digest(LABEL+bound)+digest(first)
    with store8.locked(path) as store:
        key = Ed25519PrivateKey.from_private_bytes(store.seed[1:])
        require(store.seed[0] == slot and key.public_key().public_bytes_raw() == p.witnesses[slot-1],
                "witness identity")
        require(store.decision is None, "unexpected record")
        if operation == "bind":
            require(store.initial is None, "already bound")
            store.approve_initial(binding)
            return b""
        require(store.initial == binding, "unapproved enrollment")
        _, message, _, votes = _proposal(context, raw[BOUND:])
        require(slot in votes, "unselected witness")
        _approve(log, votes[slot])
        return bytes([slot])+key.sign(message)


def _call(operation, home, slot, raw=b""):
    result = subprocess.run([sys.executable, "-I", "-B", HERE/"issuer12.py", operation,
                             home, str(slot)], input=raw, capture_output=True, timeout=20, env={})
    require(result.returncode == 0 and not result.stderr and
            len(result.stdout) == {"init": 32, "bind": 0, "vote": 65}[operation],
            "witness "+operation)
    return result.stdout


class Issuer:
    def __init__(self, home: Path, actors: dict):
        self._home = home.resolve(strict=True)
        info = self._home.stat()
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
                and not os.listdir(self._home), "empty private directory")
        witnesses = b"".join(_call("init", self._home, n) for n in PEERS)
        pairs = [b"".join(k.public_key().public_bytes_raw() for k in actors[n]) for n in PEERS]
        self.local = b"IXP3"+token_bytes(52)+witnesses+b"".join(map(digest, pairs))
        profile = provision.parse(self.local).profile
        questions = b"".join(challenge(n, profile=profile) for n in PEERS)
        self.enrollment = enroll(actors, self.local, questions)
        self._bound = self.local+self.enrollment
        self._context = _context(self._bound)
        for n in PEERS:
            _call("bind", self._home, n, self._bound)
        self._history = b""

    def issue(self, elapsed_s: int, selector: int) -> dict[int, bytes]:
        require(type(elapsed_s) is int and 0 <= elapsed_s <= 21
                and type(selector) is int and selector in (0, 1, 2), "command")
        request = self._history+bytes([elapsed_s, selector])
        mask, message, state, slots = _proposal(self._context, request)
        votes = [_call("vote", self._home, n, self._bound+request) for n in slots]
        require([v[0] for v in votes] == list(slots), "vote order")
        record = message[len(DOMAIN):]+bytes([mask])+b"".join(v[1:] for v in votes)
        p = self._context[0]
        validate(Pins(p.profile, 0, p.start, p.witnesses), record)
        if not self._history:
            self.first_votes = b"".join(votes)
            _, initial = _initial(self.local, p, state["registrations"], self.enrollment, self.first_votes)
            require(initial["record"] == record.hex(), "initial certificate")
            self._proofs = initial["proofs"]
        bundle = dict(record=record.hex(), registry=state, proofs=self._proofs)
        updates = {n: encode(n, bundle) for n in PEERS}
        self._history = request+record
        return updates


if __name__ == "__main__":
    try:
        op, directory, number = sys.argv[1:]
        data = sys.stdin.buffer.read(MAX_REQUEST+1)
        reply = _worker(op, Path(directory), int(number), data)
    except (ValueError, OSError):
        sys.exit("REJECT")
    sys.stdout.buffer.write(reply)
