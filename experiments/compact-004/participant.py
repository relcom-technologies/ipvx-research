"""COMPACT-004 Python participant. All descriptors are inherited and pre-bound."""
from contextlib import ExitStack
from pathlib import Path
import socket
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/x) for x in ("stack-007", "compact-003", "compact-002", "compact-004")]
from window_peer import WindowPeer, HEADER, main, check
from network import PROFILE, mac
from links import name
from negotiate import Port, MAGIC
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from observe_ready import TYPE, envelope


class ReadyPeer(WindowPeer):
    def __init__(self, n, root, ports, control, side, fault):
        super().__init__(n, root, ports, control)
        self.side, self.fault = side, fault
        self.channels, self.log, self.sent = {}, {}, {}
        self.encoded_tx = self.encoded_rx = 0

    def run(self, op, ms, **kwargs):
        if op != "go":
            return super().run(op, ms, **kwargs)
        check(self.fault == "none" or (self.fault == "ignore" and self.sender)
              or (self.fault == "alter" and self.n >= 3), "fault role")
        started = time.process_time_ns()
        result = super().run(op, ms, **kwargs)
        result.update(readiness={k.hex():v for k,v in self.log.items()}, encoded_tx=self.encoded_tx, encoded_rx=self.encoded_rx,
                      cpu_us=(time.process_time_ns()-started)//1000)
        return result

    def link_port(self, peer):
        if peer not in self.channels:
            public = Ed25519PublicKey.from_public_bytes(self.core.state.key(peer))
            self.channels[peer] = Port(PROFILE, self.links[peer], mac(self.n), mac(peer), public, self.key)
        return self.channels[peer]

    def exclude(self, peer, reason):
        super().exclude(peer, reason)
        if peer in self.channels:
            self.channels.pop(peer).close()

    def refresh(self):
        for port in self.channels.values():
            port.close()
        self.channels.clear()
        return super().refresh()

    def packet(self, plain, *, response=None):
        ticket = super().packet(plain, response=response)
        if response is None and plain.startswith(b"IXT1"):
            pos = HEADER.unpack_from(plain)[5]
            ticket["retry"] = self.sender.flight[pos][0] > 1
        return ticket

    def listen(self, peer, port, tag):
        state = port.tx[tag]
        log = self.log[tag]
        if state.ready or log["outcome"] == "ignored":
            return
        try:
            raw, where = self.side[peer].recvfrom(147)
        except BlockingIOError:
            return
        if (where[:3] != (name(self.n,peer),TYPE,0) or len(raw) != 146
                or raw[:14] != envelope(peer,self.n) or raw[14:82] != state.prefix):
            return
        tick = self.elapsed()//1000
        if self.fault == "ignore":
            status = "ignored"
        else:
            status = "accepted" if port.accept(raw[14:], tick) else "rejected"
        log.update(before=self.sent[tag], at=tick, outcome=status)

    def send(self, ticket):
        peer, raw = self.queue[ticket["ticket"]]
        if raw[20] in (5,6):
            port = self.link_port(peer)
            tag = port.context(raw, True).identity
            if tag in port.tx:
                self.listen(peer, port, tag)
            force = ticket.get("retry",False) if self.sender else self.was_full
            tick = self.elapsed()//1000
            wire = port.send(raw, tick, force_full=force)
            if tag not in self.log:
                self.log[tag] = dict(start=tick, outcome="waiting")
            self.sent[tag] = self.sent.get(tag,0)+1
            self.queue[ticket["ticket"]] = peer, wire
            self.encoded_tx += wire[14:18] == MAGIC
        super().send(ticket)

    def incoming(self, peer):
        raw = super().incoming(peer)
        self.was_full = raw[14:18] != MAGIC
        if self.was_full:
            self.seed = raw
            return raw
        self.encoded_rx += 1
        return self.link_port(peer).expand_candidate(raw, self.elapsed()//1000)

    def admitted(self, peer, frame):
        # Live.handle calls only after successful Peer.receive on this packet.
        if self.was_full:
            port = self.link_port(peer)
            check(frame.encode() == self.seed[14:], "wrong admitted frame")
            record = port.after_admission(self.seed, self.elapsed()//1000)
            if record is not None:
                if self.fault == "alter":
                    record = record[:-1]+bytes([record[-1]^1])
                self.current()
                check(self.side[peer].send(envelope(self.n,peer)+record) == 146, "READY send")


if __name__ == "__main__":
    with ExitStack() as stack:
        node, fault = int(sys.argv[1]), sys.argv.pop(2)
        control = stack.enter_context(socket.socket(fileno=int(sys.argv.pop(2))))
        control.settimeout(3)
        side = {}
        for peer in ((3,4) if node <= 2 else (1,2)):
            sock = stack.enter_context(socket.socket(fileno=int(sys.argv.pop(2))))
            check(sock.family == socket.AF_PACKET and sock.type == socket.SOCK_RAW and
                  sock.getsockname()[:2] == (name(node,peer),TYPE), "READY descriptor")
            sock.setblocking(False)
            side[peer] = sock
        main(lambda n, root, ports: ReadyPeer(n, root, ports, control, side, fault))
