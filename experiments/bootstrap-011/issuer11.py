"""Disposable offline witnesses for a single fixed eight-height lab plan.

One trusted local driver owns the temporary directories and requests heights
in order. Each worker reconstructs its authorized messages from public inputs.
There is no consensus protocol, external clock or protection from store rollback.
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

PLAN_SIZE = 1+312+1176
LABEL = b"IPvX/BOOTSTRAP-011/schedule\0"


def _schedule(plan):
    require(len(plan) == PLAN_SIZE and plan[0] in (1, 2), "plan")
    source, local, enrollment = plan[0], plan[1:313], plan[313:]
    pins = provision.parse(local)
    # BOOTSTRAP-008 verifies the four challenges, pinned pairs and replies.
    first, _ = messages(local, enrollment, None)
    root = BODY.unpack_from(first, len(DOMAIN))[-1]
    rows = [[enrollment[i-128:i-96].hex(), enrollment[i-96:i-64].hex()]
            for i in range(294, 1177, 294)]
    prior = pins.start
    entries = {}
    for h in range(1, 9):
        mask = 15 if h == 1 else 15 ^ (1 << ((h-2) % 4))
        state = registry(rows, None if h < 6 else [source, 3-source])
        message = DOMAIN+BODY.pack(b"IXB1", pins.profile, h, EPOCH+3*(h-1), prior,
                                   commitment(state), pins.namespace, root)
        entries[h] = mask, message, state
        prior = digest(message)
    require(entries[1][1] == first, "first body")
    return pins, entries


def _worker(operation, home, slot, raw):
    require(slot in PEERS, "slot")
    path = home/str(slot)
    if operation == "init":
        require(not raw, "init")
        key = Ed25519PrivateKey.generate()
        store8.create(path, bytes([slot])+key.private_bytes_raw())
        return key.public_key().public_bytes_raw()

    require((operation == "bind" and len(raw) == PLAN_SIZE) or
            (operation == "vote" and len(raw) == PLAN_SIZE+1), "request")
    plan = raw[:PLAN_SIZE]
    pins, entries = _schedule(plan)
    binding = digest(LABEL+plan)+digest(b"".join(bytes([mask])+msg for mask, msg, _ in entries.values()))
    with store8.locked(path) as store:
        key = Ed25519PrivateKey.from_private_bytes(store.seed[1:])
        require(store.seed[0] == slot and key.public_key().public_bytes_raw() == pins.witnesses[slot-1],
                "witness identity")
        require(store.decision is None, "unexpected record")
        if operation == "bind":
            require(store.initial is None, "already bound")
            store.approve_initial(binding)
            return b""
        h = raw[-1]
        require(store.initial == binding and h in entries, "unapproved plan or height")
        mask, message, _ = entries[h]
        require(mask & (1 << (slot-1)), "unselected witness")
        return bytes([slot])+key.sign(message)


def _call(operation, home, slot, raw=b""):
    result = subprocess.run([sys.executable, "-I", "-B", HERE/"issuer11.py", operation,
                             home, str(slot)], input=raw, capture_output=True, timeout=20, env={})
    require(result.returncode == 0 and not result.stderr and
            len(result.stdout) == {"init": 32, "bind": 0, "vote": 65}[operation],
            "witness "+operation)
    return result.stdout


class Issuer:
    def __init__(self, home: Path, actors: dict, source: int):
        require(type(source) is int and source in (1, 2), "source")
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
        self._plan = bytes([source])+self.local+self.enrollment
        self._pins, self._entries = _schedule(self._plan)
        for n in PEERS:
            _call("bind", self._home, n, self._plan)
        self._next = 1

    def issue(self, height: int) -> dict[int, bytes]:
        require(type(height) is int and height == self._next and height in self._entries, "sequence")
        mask, message, state = self._entries[height]
        slots = [n for n in PEERS if mask & (1 << (n-1))]
        votes = [_call("vote", self._home, n, self._plan+bytes([height])) for n in slots]
        require([v[0] for v in votes] == slots, "vote order")
        record = message[len(DOMAIN):]+bytes([mask])+b"".join(v[1:] for v in votes)
        p = self._pins
        validate(Pins(p.profile, 0, p.start, p.witnesses), record)
        if height == 1:
            self.first_votes = b"".join(votes)
            _, initial = _initial(self.local, p, state["registrations"], self.enrollment, self.first_votes)
            require(initial["record"] == record.hex(), "initial certificate")
            self._proofs = initial["proofs"]
        bundle = dict(record=record.hex(), registry=state, proofs=self._proofs)
        updates = {n: encode(n, bundle) for n in PEERS}
        self._next += 1
        return updates


if __name__ == "__main__":
    try:
        op, directory, number = sys.argv[1:]
        data = sys.stdin.buffer.read(PLAN_SIZE+2)
        reply = _worker(op, Path(directory), int(number), data)
    except (ValueError, OSError):
        sys.exit("REJECT")
    sys.stdout.buffer.write(reply)
