"""One NET-001-L process: node A, R or B, or the capture of one link.

The pinned F node does the protocol work. Its numbers come from the registry
selection and its state from the role's SpoolPort. main() follows F's child
entry: packet sockets and the key are opened first, then every capability is
dropped. It has never run on a stand. The offline tests use the same serve()
loop with local datagram sockets and a shared test clock.
"""
import json
import os
from pathlib import Path
import selectors
import sys
import time
from types import SimpleNamespace

if __name__ == "__main__":
    HERE = Path(__file__).resolve().parent
    sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from adapters.bcp02.binding import Selection
from bcp import build
from bcp.wire import Reject, digest, require, uint
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from runners.bcp02 import node as pinned
from runners.bcp02.common import NEIGHBORS, NODES, Events, need, read_json, sha
from runners.bcp02.linux import Clock, isolate
from runners.bcp02.node import Node, payload
from runners.bcp02.pcap import Writer
from runners.bcp02.transport import PacketPort
from state_spool import SpoolPort

# Captures also cover the wait for the setup's finality before the 7200 s window. They end with their parent.
NODE_SECONDS, CAPTURE_SECONDS = 120, 14400
FRAMES_PER_TURN = 64
ETHERTYPE = b"\x88\xb5"


def numbering(selection):
    """F's module tables with the node numbers of this registry selection."""
    ids = dict(zip("ARB", selection.nfts, strict=True))
    owner = {port: ids[role] for role, (_, ports) in NODES.items() for port in ports}
    return dict(NODES={role: (ids[role], ports) for role, (_, ports) in NODES.items()},
                NEIGHBORS={port: (owner[peer], peer) for port, (_, peer) in NEIGHBORS.items()},
                FixtureChain=lambda state: state)


def live_state(port):
    """What the F node expects from its fixture chain."""
    return SimpleNamespace(binding=port.binding, selection=port.selection, mode="active", adapter=lambda store: port,
                           connections=dict(zip(("ab", "ba"), port.selection.connections, strict=True)))


class LiveNode(Node):
    """F's node without its two fixed numbers. A refused state read is an event, not a crash."""

    def tick(self):
        try:
            super().tick()
        except Reject as err:
            self.events.emit("REJECT", reject=err.code, variant=self.variant)

    def command(self, line):
        try:
            super().command(line)
        except Reject as err:
            self.events.emit("REJECT", reject=err.code, variant=self.variant)
            self.events.emit("BARRIER_ACK", stage=line.strip().split(":")[1], variant=self.variant)

    def prepare(self, index=0):
        a, _, b = self.chain.selection.nfts
        size = {"P02": 568, "N01": 569}.get(self.case, 128)
        plain = payload(self.run, self.case, index, size)
        message = digest(f"{self.run}/{self.case}/{self.variant}/{index}".encode())
        if self.case != "N01":
            self.cores["a0"].stage(message, plain, b, **self.clock())
        self.events.emit("ISSUED", message_id_override=message.hex(), payload_sha256=sha(plain), ordinal=index,
                         payload_bytes=len(plain), variant=self.variant)
        path, edges = self.route("a0", b)
        sid = self.session("a0")
        frame = self.cores["a0"].prepare_data(
            plaintext=plain, path=path, edges=edges, connection=self.chain.connections["ab"], session=sid,
            sequence=self.seq(sid), message=message, packet_id=digest(message+b"data"), key=self.key,
            expires=self.clock()["now"]+60, **self.clock())
        self.last_data = frame
        return frame, plain

    def response(self, data, kind=6, phase=2, result=b"", message=None):
        a = self.chain.selection.nfts[0]
        f = data.fields
        path, edges = self.route("b0", a)
        sid = self.session("b0")
        msg = f["message"] if message is None else message
        plain = (build.receipt_plaintext(a, msg, f["request_hash"], phase, result) if kind == 6
                 else build.error_plaintext(a, msg, f["request_hash"], 18))
        return self.cores["b0"].send_packet(kind, plain, msg, os.urandom(32), f["request_hash"], path, edges,
                                            self.chain.connections["ba"], sid, self.seq(sid), self.key, **self.clock())

    def received_receipt(self, frame, plaintext):
        a, _, b = self.chain.selection.nfts
        message = frame.fields["message"]
        key = uint(a, 32), message
        row = self.journal.db.execute("SELECT phase,result FROM receipts WHERE source=? AND message=?", key).fetchone()
        if not row or row[0] != 2:
            return
        plain, = self.journal.db.execute("SELECT plaintext FROM requests WHERE source=? AND message=?", key).fetchone()
        require(row[1] == digest(digest(plain)), "INVALID_PAYLOAD")
        if frame.kind == 7 or plaintext[96] != 2:
            self.events.emit("RECEIPT_RETAINED", frame, result_matches=True, variant=self.variant)
            return
        self.events.emit("COMPLETED", frame, result_matches=True, variant=self.variant)
        if self.scheduler.pending and self.scheduler.pending["message"] == message:
            self.scheduler.finish(message)
            self.finished += 1
        if self.case == "N05" and not self.duplicates_sent:
            self.duplicates_sent = True
            self.retry_last()
        if self.case == "N10":
            try:
                self.cores["a0"].stage(message, plain+b"conflict", b, **self.clock())
            except Reject as err:
                self.events.emit("REJECT", frame, reject=err.code, variant=self.variant)


class Capture:
    """Every frame of one link in a classic PCAP. MARK closes one interval of the running file."""

    def __init__(self, ports, file, say, wall):
        self.ports, self.file, self.writer, self.say, self.wall = ports, file, Writer(file), say, wall
        self.stopped = False

    def handle(self, name, raw):
        self.writer.append(raw, self.wall())
        if raw[12:14] != ETHERTYPE:
            self.say(dict(decision="FAIL_ISOLATION", frame_sha256=sha(raw)))

    def command(self, line):
        need(line in ("MARK", "STOP"), "capture accepts only MARK and STOP")
        drain(self.ports, self)
        os.fsync(self.file.fileno())
        if line == "STOP":
            self.stopped = True
            return
        statistics, = (port.statistics() for port in self.ports.values())
        self.say(dict(decision="MARK", bytes=self.writer.bytes, packets=statistics["packets"],
                      drops=statistics["drops"], unfiltered=statistics["unfiltered"]))

    def tick(self):
        pass

    def close(self):
        self.file.close()


def drain(ports, actor, limit=None):
    for name, port in ports.items():
        count = 0
        while limit is None or count < limit:
            try:
                raw = port.recv()
            except BlockingIOError:
                break
            count += 1
            if raw is not None:
                actor.handle(name, raw)


def serve(control, ports, actor, *, seconds, lockstep=None):
    """Obey the parent, take frames, tick. In lockstep a turn happens only when the parent asks."""
    pending, started = b"", time.monotonic()
    with selectors.DefaultSelector() as selector:
        selector.register(control, selectors.EVENT_READ)
        for port in () if lockstep else ports.values():
            selector.register(port, selectors.EVENT_READ)
        while time.monotonic() - started < seconds:
            if any(key.fileobj == control for key, _ in selector.select(seconds if lockstep else 0.02)):
                data = os.read(control, 65536)
                if not data:
                    raise EOFError("parent closed")
                *lines, pending = (pending + data).split(b"\n")
                for line in lines:
                    if lockstep and line == b"SYNC":
                        drain(ports, actor, FRAMES_PER_TURN)
                        actor.tick()
                        lockstep()
                    else:
                        actor.command(line.decode())
                    if actor.stopped:
                        return
            if not lockstep:
                drain(ports, actor, FRAMES_PER_TURN)
                actor.tick()
    raise TimeoutError("child runtime bound reached")


def say(event):
    print(json.dumps(event), flush=True)


def run(c, ports, *, key=None, policy=None, clock, wall, monotonic, lockstep=None):
    """Everything after the sockets are open. Relative paths lie in the child's own folder."""
    if c["role"] == "capture":
        with open("capture.pcap", "xb") as file:
            actor = Capture(ports, file, say, wall)
            say(dict(decision="READY", policy=policy, monotonic=monotonic()))
            serve(sys.stdin.fileno(), ports, actor, seconds=CAPTURE_SECONDS, lockstep=lockstep)
        return
    selection = Selection(tuple(c["nfts"]), *(tuple(map(bytes.fromhex, c[k])) for k in ("edges", "connections")))
    vars(pinned).update(numbering(selection))  # this process holds exactly one node
    events, node = Events("events.jsonl", c["run_id"], c["role"], say), None
    events.case = c["case"]
    try:
        binding = SimpleNamespace(profile=bytes.fromhex(c["profile"]), fingerprint=bytes.fromhex(c["fingerprint"]),
                                  addresses=tuple(map(bytes.fromhex, c["addresses"])))
        port = SpoolPort(c["spool"], bytes.fromhex(c["public"]), binding, selection, publication=c["publication"],
                         not_after=c["not_after"], wall=wall, monotonic=monotonic)
        registered = port.read(selection, now=clock()["now"], clock_trusted=True).view.latest.nodes[key["nft"]]
        need(registered.signing_key == public_bytes(Ed25519PrivateKey, key["signing"])
             and registered.encryption_key == public_bytes(X25519PrivateKey, key["encryption"]), "key is not registered")
        node = LiveNode(c["role"], c["run_id"], c["case"], live_state(port), key, ports, events, clock,
                        defer_handshake=c["defer"])
        events.emit("READY", policy=policy, role="node", interfaces={name: p.ifindex for name, p in ports.items()})
        serve(sys.stdin.fileno(), ports, node, seconds=NODE_SECONDS, lockstep=lockstep)
    except BaseException as err:
        # The parent and the reviewer get the type only.
        events.emit("CHILD_ERROR", error_type=type(err).__name__)
        raise
    finally:
        if node is None:
            events.close()
        else:
            node.close()


def public_bytes(kind, private):
    return kind.from_private_bytes(bytes.fromhex(private)).public_key().public_bytes_raw()


def main(path):
    os.umask(0o077)
    c = read_json(path)
    need(os.stat("/proc/self/ns/net").st_ino == c["namespace_inode"], "child in wrong namespace")
    key = read_json(c["key"]) if c["role"] != "capture" else None
    ports = {name: PacketPort(name, capture=c["role"] == "capture") for name in c["ports"]}
    clock = Clock(time.time(), time.monotonic())
    # Sockets, key and state files are open. From here on the process can open no other socket.
    policy = isolate(c["uid"])
    run(c, ports, key=key, policy=policy, clock=clock.read, wall=time.time, monotonic=time.monotonic)


if __name__ == "__main__":
    main(sys.argv[1])
