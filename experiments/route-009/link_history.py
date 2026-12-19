"""Reconstruct local post-event state from audited transit histories."""
from dataclasses import dataclass
from struct import pack

from profile8 import PEER_LINKS, check, initiates


@dataclass
class Port:
    pending: tuple = (0, bytes(32))
    active: bytes | None = None
    provisional: bool = False
    answered: bool = False
    sent: int = 0
    received: int = 0

    def encode(self):
        flags = int(self.active is not None) | (self.provisional << 1) | (self.answered << 2)
        return pack(">B32s32sBQQ", *self.pending, self.active or bytes(32), flags,
                    self.sent, self.received)


class History:
    """Check local causal edges and observed actions before encoding the expected answer."""

    def __init__(self, node, generation):
        self.peers = PEER_LINKS[node]
        check(node in (7, 13) and len(self.peers) == 2, "two transit ports")
        self.preferred = {n for n in self.peers if initiates(node, n)}
        self.recovery = generation == 1
        self.ports = {n: Port() for n in self.peers}
        self.owed = None

    def mask(self, peers):
        return sum(1 << self.peers.index(n) for n in peers)

    def ready(self):
        return all(p.active is not None and not p.provisional for p in self.ports.values())

    def probes(self):
        if self.recovery:
            return {n for n, p in self.ports.items() if p.provisional or
                    (p.active is None and not p.answered)}
        return {n for n in self.preferred if self.ports[n].active is None}

    def encode(self):
        owed = pack(">BB32s", *self.owed) if self.owed else bytes(34)
        return (bytes((self.ready(), self.mask(self.probes()))) + owed +
                b"".join(self.ports[n].encode() for n in self.peers))

    def observe(self, op, peer, frame, action):
        """For already audited inputs only. An unexplained observation stops the export."""
        p = self.ports[peer]
        port = self.peers.index(peer)
        kind, f = frame.kind, frame.fields
        tx = op == 3
        short = kind == 4 and len(f["path"]) == 1
        if self.owed:
            binding = f["initiator_nonce"] if kind == 2 else f.get("session")
            check(tx and (kind, port, binding) == self.owed and (kind != 4 or short),
                  "wrong immediate response")
            self.owed = None
        else:
            check(not tx or (kind not in (2, 3) and not short), "unexpected immediate send")
        if op == 4:
            check(action == "reject" and kind == 1, "unexpected upstream refusal")
            return 0
        if kind == 1:
            if tx:
                check(peer in self.probes(), "unscheduled probe")
                p.pending = (2, f["nonce"])
            elif self.recovery and peer in self.preferred and p.active is None:
                check(action == "prefer", "missing crossed HELLO decision")
                return 6
            else:
                self.owed = (2, port, f["nonce"])
        elif kind in (2, 3):
            if tx and kind == 2:
                p.pending = (3, f["session"])
                p.answered = self.recovery and peer not in self.preferred
            else:
                binding = ((2, f["initiator_nonce"]) if kind == 2 or tx else (3, f["session"]))
                if p.pending != binding:
                    check(not tx and action == "superseded", "unexpected pending slot")
                    return 2
                if kind == 2:
                    self.owed = (3, port, f["session"])
                else:
                    if not tx and (self.recovery or p.active is not None):
                        self.owed = (4, port, f["session"])
                    check(p.active != f["session"], "same-session reinstall")
                    self.ports[peer] = Port(active=f["session"], answered=p.answered,
                                            provisional=tx and self.recovery)
        else:
            check(kind in (4, 5, 6), "unsupported input")
            if p.active != f["session"]:
                check(not tx and kind == 4 and action == "reject", "unexplained session")
                return 3
            seq = f["sequence"]
            if tx:
                check((seq == 1 if short else self.ready()) and seq == p.sent+1, "unready or misnumbered send")
                p.sent = seq
            else:
                check(seq > p.received, "non-increasing accepted input")
                p.received = seq
                if kind == 4:
                    provisional = p.provisional
                    p.provisional = False
                    if short:
                        check(provisional and seq == 1 and action is None, "unexpected direct return")
                        return 7
                    if not self.ready():
                        check(action == "hold", "missing hold")
                        return 5
                else:
                    check(self.ready(), "data on unready router")
        check(action is None, "unexpected signed disposition")
        return 1
