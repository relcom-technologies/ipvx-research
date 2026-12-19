"""One local actor with two pre-bound BCP links and an optional fixture-specific factory."""
from contextlib import ExitStack
import ctypes
import json
import socket
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from links import PAIRS, TYPE, carrier, check, incoming, name, status
from network import NameFailure, mac
from peer import Peer
from bcp.wire import Reject, ethernet
from record import statement


def drop_privileges():
    # Clear all effective, permitted and inheritable capabilities before
    # generating keys or accepting input. No exec or new sockets in actors.
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)()
    check(ctypes.CDLL(None).capset(header, data) == 0, "cannot drop capabilities")
    flags = status()
    check(int(flags["NoNewPrivs"]) == 1 and
          all(int(flags[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh")), "actor capabilities")


def audit(event, args):
    if event.startswith(("socket.", "subprocess.")) or event in ("os.exec", "os.fork", "os.system"):
        raise RuntimeError("only pre-bound links allowed")


class EthernetActor(Peer):
    def __init__(self, number, directory, ports):
        super().__init__(number, directory)
        self.ports = ports
        self.queue = {}
        self.serial = 0

    def emit(self, peer, frame):
        check(peer in self.ports and not self.compact and len(self.queue) < 8, "queue or mode")
        destination = b"\xff"*6 if frame.kind == 1 else mac(peer)
        raw = ethernet(destination, mac(self.n), frame.encode())
        check(len(raw) <= 1514, "MTU")
        self.serial += 1
        self.queue[self.serial] = peer, raw
        return dict(to=peer, kind=frame.kind, ticket=self.serial, length=len(raw))

    def receive(self, peer):
        raw = incoming(self.ports[peer], self.n, peer)
        return super().receive(peer, dict(to=self.n, destination=raw[:6].hex(), mode="full", body=raw[14:].hex()))

    def run(self, op, ms, **kwargs):
        if op == "send":
            check(ms == self.ms, "unexpected transmit clock")
            peer, raw = self.queue.pop(kwargs["ticket"])
            check(self.ports[peer].send(raw) == len(raw), "short Ethernet send")
            return len(raw)
        if op == "down":
            peer = kwargs["peer"]
            carrier(self.n, peer, 0)
            self.ports.pop(peer).close()
            self.queue = {k:v for k, v in self.queue.items() if v[0] != peer}
        value = super().run(op, ms, **kwargs)
        if op in ("start", "result"):
            # Evidence only. The random stream ID belongs to this public test.
            identity, size, checksum = (self.sender if op == "start" else self.receiver).manifest
            check(checksum.hex() == (value if op == "start" else value["digest"]), "stream hash mismatch")
            anchor = self.core.state.latest.checkpoint.block_hash
            message = statement(op, anchor, self.n, identity, size, checksum)
            return dict(value=value, stream=identity.hex(), signature=self.key.sign(message).hex())
        return value


def main(factory=EthernetActor):
    drop_privileges()
    n = int(sys.argv[1])
    with ExitStack() as stack:
        ports = {}
        for arg in sys.argv[2:]:
            peer, fd = map(int, arg.split("="))
            handle = stack.enter_context(socket.socket(fileno=fd))
            check(handle.family == socket.AF_PACKET and handle.type == socket.SOCK_RAW and
                  handle.getsockname()[:2] == (name(n, peer), TYPE), "unexpected descriptor")
            handle.settimeout(3)
            ports[peer] = handle
        check(set(ports) == {b for a, b in PAIRS if a == n}, "missing links")
        sys.addaudithook(audit)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        actor = factory(n, directory, ports)
        stack.callback(actor.close)
        for line in sys.stdin.buffer:
            check(len(line) <= 65536, "control size")
            try:
                reply = dict(result=actor.run(**json.loads(line)))
            except (Reject, NameFailure) as err:
                reply = dict(reject=err.code)
            print(json.dumps(reply, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
