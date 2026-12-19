"""Directional COMPACT-003 readiness for already authenticated BCP sessions."""
from dataclasses import dataclass
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compact-001"))
from compact import Context, MAGIC
from bcp.core import Decision
from bcp.wire import decode_ethernet, digest, require

DOMAIN = b"IPvX/COMPACT-003/ready\0"
LIMIT = 64


def statement(tag, raw):
    return b"IXA1" + tag + digest(raw)


@dataclass
class Pending:
    prefix: bytes
    start: int
    attempts: int = 0
    ready: bool = False


class Port:
    """One local port for one admitted session. Discard it on any binding change."""

    def __init__(self, profile, session, local_mac, peer_mac, peer_key, signer, *, enabled=True):
        require(type(session) is bytes and len(session) == 32 and any(session), "AUTH_FAILED")
        self.profile, self._session = profile, session
        self.local, self.peer = local_mac, peer_mac
        self.key, self.signer = peer_key, signer
        self.enabled = enabled
        self.tx, self.rx = {}, {}
        self.last = 0

    def tick(self, ms):
        require(type(ms) is int and self.last <= ms < 2**64, "TIME_UNTRUSTED")
        self.last = ms

    def close(self):
        self._session = None
        self.tx.clear()
        self.rx.clear()

    def context(self, raw, outgoing):
        dst, src, frame = decode_ethernet(raw, self.profile)
        pair = (self.local, self.peer) if outgoing else (self.peer, self.local)
        require((src, dst) == pair and frame.kind in (5, 6)
                and frame.fields["session"] == self._session, "AUTH_FAILED")
        return Context.from_frame(frame)

    def send(self, raw, ms, *, force_full=False):
        """Call only for a fully formed, locally authorized outgoing frame."""
        self.tick(ms)
        ctx = self.context(raw, True)
        if not self.enabled:
            return raw
        tag = ctx.identity
        if tag not in self.tx:
            if len(self.tx) < LIMIT:
                self.tx[tag] = Pending(statement(tag, raw), ms)
            return raw
        seed = self.tx[tag]
        if force_full or not seed.ready or ms-seed.start >= 300000:
            return raw
        return raw[:14] + ctx.pack(raw[14:])

    def accept(self, record, ms):
        self.tick(ms)
        if type(record) is not bytes or len(record) != 132 or record[:4] != b"IXA1":
            return False
        seed = self.tx.get(record[4:36])
        if (seed is None or seed.ready or ms-seed.start >= 1000 or
                seed.attempts >= 3 or seed.prefix != record[:68]):
            return False
        seed.attempts += 1
        try:
            self.key.verify(record[68:], DOMAIN+seed.prefix)
        except InvalidSignature:
            return False
        seed.ready = True
        return True

    def expand_candidate(self, raw, ms):
        """Only reconstruct. The caller must pass the result to BCP admission."""
        self.tick(ms)
        require(self.enabled and 346 <= len(raw) <= 1514, "MALFORMED_HEADER")
        entry = self.rx.get(raw[18:50])
        require(entry is not None, "STATE_UNAVAILABLE")
        ctx, start = entry
        require(ms-start < 300000, "EXPIRED")
        full = raw[:14] + ctx.expand(raw[14:])
        self.context(full, False)
        return full

    def after_admission(self, raw, ms):
        """Only for a full frame just admitted by the receiver on this port."""
        self.tick(ms)
        ctx = self.context(raw, False)
        tag = ctx.identity
        if not self.enabled or tag in self.rx or len(self.rx) >= LIMIT:
            return None
        self.rx[tag] = ctx, ms
        prefix = statement(tag, raw)
        return prefix + self.signer.sign(DOMAIN+prefix)

    def receive(self, raw, ms, admit):
        """admit must raise on *any* BCP failure. It owns all delivery decisions."""
        if raw[14:18] == MAGIC:
            return self.checked(self.expand_candidate(raw, ms), admit), None
        self.tick(ms)
        self.context(raw, False)
        result = self.checked(raw, admit)
        return result, self.after_admission(raw, ms)

    @staticmethod
    def checked(raw, admit):
        result = admit(raw)
        require(isinstance(result, Decision) and result.action in ("DELIVER", "FORWARD")
                and result.frame.encode() == raw[14:], "AUTH_FAILED")
        return result
