"""Experimental offline representation. Reconstruct before core verification."""
from dataclasses import dataclass
from math import isfinite

from bcp.wire import decode, digest, ethernet, header, require, uint

MAGIC = b"IXC1"
DOMAIN = b"IPvX/COMPACT-001\0"


@dataclass(frozen=True)
class Context:
    profile: bytes
    kind: int
    session: bytes
    hop: int
    path: tuple
    static: bytes

    @classmethod
    def from_frame(cls, frame):
        require(frame.kind in (5, 6, 7), "UNSUPPORTED_VERSION")
        f = frame.fields
        p = f["info_prefix"]
        return cls(frame.profile, frame.kind, f["session"], f["hop_index"], f["path"],
                   p[:240]+p[352:356]+p[360:])

    @property
    def identity(self):
        return digest(DOMAIN + self.profile + uint(self.kind, 1) + self.session
                      + uint(self.hop, 1) + self.static)

    def pack(self, raw):
        frame = decode(raw, self.profile)
        require(self == Context.from_frame(frame), "PROFILE_MISMATCH")
        f = frame.fields
        record = (MAGIC + self.identity + uint(f["sequence"], 8) + f["info_prefix"][240:352]
                  + f["enc"] + f["ciphertext"] + f["source_signature"] + f["signature"])
        require(self.expand(record) == raw, "NONCANONICAL")
        return record

    def expand(self, record):
        """Return untrusted BCP bytes. No authorization occurs here."""
        require(type(record) is bytes and 332 <= len(record) <= 1500 and record[:4] == MAGIC,
                "MALFORMED_HEADER")
        require(record[4:36] == self.identity, "PROFILE_MISMATCH")
        ct = record[188:-128]
        head = header(self.kind, 700+72*len(self.path)+len(ct), self.profile)
        p = (self.static[:240]+record[44:156]+self.static[240:244]
             + uint(len(ct), 2)+bytes(2)+self.static[244:])
        body = p + record[156:188] + digest(ct) + ct + record[-128:-64]
        hop = (self.session + record[36:44] + uint(self.hop, 1) + bytes(7) + digest(body)
               + uint(self.path[self.hop], 32) + uint(self.path[self.hop+1], 32))
        return head + body + hop + record[-64:]


class Receiver:
    def __init__(self, core):
        self.core = core
        self.entries = {}

    def full(self, source_mac, payload, **clock):
        decision = self.core.receive(ethernet(self.core.local_mac, source_mac, payload), **clock)
        context = Context.from_frame(decision.frame)
        t = clock["monotonic"]
        self.entries = {k: v for k, v in self.entries.items() if v[1] > t}
        if context.identity in self.entries or len(self.entries) < 64:
            self.entries[context.identity] = context, t+300
        return decision

    def receive(self, source_mac, record, **clock):
        require(type(record) is bytes and 332 <= len(record) <= 1500 and record[:4] == MAGIC,
                "MALFORMED_HEADER")
        entry = self.entries.get(record[4:36])
        require(entry is not None, "STATE_UNAVAILABLE")
        context, end = entry
        t = clock["monotonic"]
        require(type(t) in (float, int) and isfinite(t) and t >= 0, "TIME_UNTRUSTED")
        require(t < end, "EXPIRED")
        raw = ethernet(self.core.local_mac, source_mac, context.expand(record))
        return self.core.receive(raw, **clock)
