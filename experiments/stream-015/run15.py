"""Run one predeclared series on private pipes. Only the participants grant."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import renewal
from sites import Sites, TOTAL
from run14 import Controller, Capture, bounded, public_files, setup, save, write_new
from exercise import Worker
from binding import Relay
from audit_bulk import PACKET, PCAP, require
from verify14 import packets
from topology import mac

PORTS = HERE.parent/"interop-008"/"ports"
PYTHON = [sys.executable, "-I", "-B"]
LOSS = {"pass": None, "outbound": 4, "inbound": 11}


class Opening(Sites):
    def open_pair(self, *args):
        pair, accepted = super().open_pair(*args)
        self.opens = pair[0]
        return pair, accepted

    def extend(self):
        raise AssertionError("no collective grant")

    def provision(self, n, paths):
        nodes = paths[1]["nodes"]
        local = []
        for record, t, wire in zip(self.frames, self.observed, packets(bytes(self.capture)), strict=True):
            a, b, _ = record
            if n in (a, b):
                local.append([t, a, b, wire.hex()])
        return dict(node=n, source=self.source, checkpoint=self.snap.checkpoint.encode().hex(),
                    contexts=[p["context"].hex() for p in paths],
                    sessions=[self.session[a, b].hex() for a, b in zip(nodes, nodes[1:])],
                    opens=[v.hex() for v in self.opens] if n == self.source else [], local=local)


@contextmanager
def process(command, directory, ports=()):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=directory,
                          pass_fds=ports, env={}) as child:
        try:
            yield Worker(child)
        finally:
            if child.poll() is None:
                child.kill()


def exited(port):
    proc = port.process
    require(proc.wait(timeout=1) == 0 and proc.stdout.read(1) == b"", "worker exit")


def spawn(tools, observer, folder, paths, ends, digest, stack, *, actor=HERE/"node15.py"):
    go, library = tools
    source = observer.lab.source
    pair = SimpleNamespace(actors={})
    for sending, name in ((True, "tx"), (False, "rx")):
        cmd = [go] if (source == 1) == sending else [*PYTHON, PORTS/"peer.py"]
        cmd.append("renew-send" if sending else "file-receive")
        port = stack.enter_context(process(cmd, folder/name))
        port.write(**setup(source, sending, digest, paths, ends))
        require(port.read() == {"ready": True}, "endpoint initialization")
        setattr(pair, name, port)
    for i, n in enumerate(paths[1]["nodes"]):
        endpoint = pair.tx if i == 0 else pair.rx if i == 7 else None
        ports = () if not endpoint else (endpoint.process.stdin.fileno(), endpoint.process.stdout.fileno())
        cmd = [*PYTHON, actor, library, *map(str, ports)]
        directory = folder/f"actor-{n}"
        directory.mkdir(mode=0o700)
        port = stack.enter_context(process(cmd, directory, ports))
        pair.actors[n] = port
    for n, port in pair.actors.items():
        raw = json.dumps(observer.lab.provision(n, paths), separators=(",", ":")).encode()+b"\n"
        require(len(raw) <= 250_000 and port.process.stdin.write(raw) == len(raw), "bootstrap bound")
        port.process.stdin.flush()
        require(port.read() == {"ready": n}, "participant setup")
    return pair


class Hops:
    """A primary C chain and a second chain owned by the six local processes."""
    def __init__(self, library, paths, pair, stack, capture, clock):
        self.paths, self.actors = paths, pair.actors
        self.tap, self.now = capture.receive, clock
        p = paths[0]
        f, r = p["forward"], p["reverse"]
        self.primary = {}
        for i, n in enumerate(p["nodes"][1:7], 1):
            keys = f[i-1]+f[i]+r[i]+r[i-1]
            relay = stack.enter_context(Relay(library, 0, i, TOTAL, p["nodes"], p["context"], keys))
            relay.grant(0, p["until"])
            self.primary[n] = relay

    def alternate(self, n, i, side, frame):
        reply = self.actors[n].request(direction=side, frame=frame.hex())
        return bytes.fromhex(reply["frame"])

    def route(self, lane, side, at, frame):
        nodes = self.paths[lane]["nodes"][::-1 if side else 1]
        edges = [self.tap(nodes[0], nodes[1], frame)]
        for i, n in enumerate(nodes[1:7], 1):
            if lane == 1:
                raw = self.alternate(n, i, side, edges[-1])
            else:
                relay = self.primary[n]
                raw = relay.frame(side, self.now(), edges[-1])
                require(relay.current(self.now()), "primary expiry")
            edges.append(self.tap(n, nodes[i+1], raw))
        return edges


class Observe:
    # Reuse the file handoff and accounting without inheriting the older
    # controller's scheduled extension, its grant method or its timers.
    now = Controller.now
    read = Controller.read
    hop = Controller.hop
    disconnect = Controller.disconnect
    receive = Controller.receive
    send_batch = Controller.send_batch
    receiver_finished = Controller.receiver_finished

    def __init__(self, lab, variant):
        self.lab, self.case = lab, lab.fault
        self.timing = dict(events=[], stopped=None, renewed=None)
        self.receiver = []
        self.lost = self.exited = None
        self.compared = self.frontier = 0
        self.variant = variant
        self.waves = dict(origins=[], actions=[])
        self.trace = bytearray(PCAP)

    def start(self, pair):
        self.origin = time.monotonic_ns()//1000*1000
        self.lab.start_clock(self.now)
        for actor in pair.actors.values():
            actor.write(start=True)
        for actor in pair.actors.values():
            self.waves["origins"].append(actor.read()["origin"]-self.origin//1000)
        pair.rx.write(op="start")
        pair.tx.write(op="start")

    def event(self, pair):
        # No controller wakeup or deadline. Only the endpoint can request a wave.
        result = pair.tx.read()
        if result != {"done": True}:
            self.timing["events"].append(dict({k: v for k, v in result.items() if k != "frames"},
                                               seen=self.now()))
        return result

    def deliver(self, port, index, raw):
        return port.request(renew=raw)

    def exchange_routes(self, pair):
        require(self.event(pair)["op"] == "renew", "missing endpoint request")
        # Dispatch only to the actual MAC on each emitted Ethernet frame.
        ports = {mac(n): n for n in pair.actors}
        n, raw = self.lab.source, None
        for index in range(15):
            sent = self.now()
            result = self.deliver(pair.actors[n], index, raw)
            if result is None:
                return
            seen = self.now()
            local, grant, receipt = result["at"], result["grant"], result["receipt"]
            self.waves["actions"].append([n, sent, local, grant, seen])
            if receipt is not None:
                require(receipt["op"] == "granted" and n in (1, 2), "unexpected receipt")
                if n == self.lab.source:
                    self.timing["events"].append(dict(receipt, seen=seen))
                else:
                    self.timing["renewed"] = dispatch = self.waves["origins"][7]+grant
                    self.receiver.append([dispatch, seen, receipt])
            raw = result["output"]
            if raw is None:
                require(index == 14 and n == self.lab.source and receipt, "early wave stop")
                return
            frame = bytes.fromhex(raw)
            target = ports[frame[:6]]
            require(frame[6:12] == mac(n) and self.lab.up_link(n, target), "wrong physical link")
            self.trace.extend(PACKET.pack(*divmod(seen, 1_000_000), len(frame), len(frame)))
            self.trace.extend(frame)
            if index+1 == LOSS[self.variant]:
                return
            n = target
        raise ValueError("unbounded exchange")

    def primary(self, pair, capture):
        self.start(pair)
        for first in range(0, 40_960, 10_240):
            self.send_batch(pair, capture, 0, first, first+10_240, False)
            require(self.event(pair)["op"] == "accepted", "missing prefix ACK")
        self.send_batch(pair, capture, 0, 40_960, TOTAL, True)
        require(self.lost and self.lab.offline, "missing final outage")
        self.exchange_routes(pair)

    def exchange(self, pair, capture, digest):
        self.primary(pair, capture)
        if self.variant == "pass":
            self.send_batch(pair, capture, 1, 40_960, TOTAL, False)
            final = self.event(pair)
            require(final["op"] == "accepted" and final["digest"] == digest, "replacement ACK")
            require(self.event(pair) == {"done": True}, "sender completion")
        else:
            require(self.event(pair)["op"] == "expired", "unexpected sender outcome")
        exited(pair.tx)
        self.timing["finished"] = self.now()
        if self.variant != "pass":
            require(self.read(pair)["op"] == "closed" and self.read(pair) == {"done": True},
                    "unexpected receiver outcome")
            exited(pair.rx)
            self.exited = self.now()
        self.receiver_finished(pair)
        for n, actor in pair.actors.items():
            require(actor.request(stop=True) == {"stopped": n}, "participant stop")
            exited(actor)


def trial(tools, root, source, variant, payload, seen):
    from verify15 import read

    row = dict(source=source, fault="final", variant=variant, sha256=sha256(payload).hexdigest())
    return record(tools, root/f"{source}-{variant}", row, payload,
                  lambda lab: Observe(lab, variant),
                  lambda: read(root, source, variant, seen=seen))


def record(tools, case, row, payload, observe, replay, *, opening=Opening,
           actor=HERE/"node15.py", transit=Hops):
    """Keep the same watchdog, immutable files and failure evidence across profiles."""
    case.mkdir(mode=0o700)
    source = row["source"]
    observer = None
    stage = "opening"
    try:
        with bounded():
            with ExitStack() as stack:
                lab = opening(source, "final", stack)
                stack.callback(save, case/"control.json", lab.report)
                stack.callback(write_new, case/"control.pcap", lab.capture)
                paths, ends = lab.admit(payload)
                observer = observe(lab)
                row.update(timing=observer.timing, receiver=observer.receiver, waves=observer.waves)
                stack.callback(write_new, case/"renew.pcap", observer.trace)
                stage = "provision"
                folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                for name in ("tx", "rx"):
                    (folder/name).mkdir(mode=0o700)
                write_new(folder/"tx"/"input", payload)
                with ExitStack() as children:
                    pair = spawn(tools, observer, folder, paths, ends, row["sha256"], children,
                                 actor=actor)
                    stage = "exchange"
                    stream = children.enter_context((case/"bulk.pcap").open("xb"))
                    capture = Capture(stream, observer.hop, observer.now)
                    pair.transit = transit(tools[1], paths, pair, children, capture, observer.now)
                    observer.exchange(pair, capture, row["sha256"])
                for path in (folder/"tx"/"input", folder/"rx"/"received"):
                    require(list(path.parent.iterdir()) == [path] and not path.is_symlink()
                            and path.is_file() and path.read_bytes() == payload, "file comparison")
                row.update(lost=observer.lost, exit_us=observer.exited)
                save(case/"trial.json", row)
            stage = "audit"
            return replay()
    except BaseException as exc:
        if observer is not None:
            row.update(lost=observer.lost, exit_us=observer.exited)
        save(case/"stopped.json", dict(stage=stage, error=type(exc).__name__, partial=row))
        raise


def series(go, library, root):
    require(all(path.is_absolute() and path.is_file() for path in (go, library)), "tool paths")
    inputs = public_files()
    root.mkdir(mode=0o700)
    for source, payload in inputs.items():
        write_new(root/f"input-{source}", payload)
    seen = set()
    for source in (2, 1):
        for variant in LOSS:
            print(source, variant, flush=True)
            result = trial((go, library), root, source, variant, inputs[source], seen)
            print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage: run15.py ABSOLUTE_GO_PEER ABSOLUTE_C_RELAY NEW_DIRECTORY")
    series(*(Path(name) for name in sys.argv[1:]))
