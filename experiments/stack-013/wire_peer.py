"""Run one STACK-013 case with only prebound virtual Ethernet descriptors."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
from struct import pack
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-012"))
from exercise_relay import CASES, PORT, T, Check, RelayFixture, Trial, equal, load
from relay_fixture import A, B, S, ethernet, mac, wire
from actor import drop_privileges
from links import TYPE, PAIRS, check, incoming, name


class Circuit:
    def __init__(self, path, descriptors, stack):
        self.file = stack.enter_context(path.open("xb"))
        self.file.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.ports, self.taps = {}, {}
        self.last = 0
        self.frames = []
        active = [p for p in PAIRS if S in p]
        for (pair, group), fd in zip([(p, self.ports) for p in active]+[(p, self.taps) for p in PAIRS],
                                     descriptors, strict=True):
            sock = stack.enter_context(socket.socket(fileno=int(fd)))
            sock.set_inheritable(False)
            check(sock.family == socket.AF_PACKET and sock.type == socket.SOCK_RAW and
                  sock.getsockname()[:2] == (name(*pair), TYPE), "unexpected descriptor")
            sock.settimeout(3)
            group[pair] = sock

    def hop(self, src, dst, raw):
        equal(self.ports[src, dst].send(raw), len(raw))
        captured = incoming(self.taps[dst, src], dst, src)
        stamp = time.time_ns()//1000
        check(stamp > self.last, "capture clock")
        self.last = stamp
        self.file.write(pack("<IIII", *divmod(stamp, 1000000), len(captured), len(captured))+captured)
        self.file.flush()
        self.frames.append((src, dst, len(captured)))
        actual = incoming(self.ports[dst, src], dst, src)
        check(raw == actual == captured, "wire or tap mismatch")
        return actual

    def setup(self, src, message):
        dst = message["to"]
        raw = ethernet(bytes.fromhex(message["destination"]), mac(src), bytes.fromhex(message["body"]))
        return wire(dst, self.hop(src, dst, raw))


class Output:
    def __init__(self, fixture):
        self.fixture = fixture

    def send(self, raw):
        f = self.fixture
        received = f.circuit.hop(S, B, raw)
        f.sent.append(received)
        return len(received)


class Linked(RelayFixture):
    def __init__(self, home, row, circuit):
        super().__init__(home, row)
        self.circuit = circuit

    def _pop(self, ticket):
        return self.circuit.setup(S, super()._pop(ticket))

    def _setup(self, peer, message):
        return super()._setup(peer, self.circuit.setup(peer, message))

    def ingress(self):
        return self.circuit.hop(A, S, super().ingress())


class Deadlines(Check):
    def control(self, send, name, key):
        if name in CASES:
            return super().control(send, name, key)
        raw, = self.f.records
        self.f.set_time(T+(61 if name == "limit" else 62))
        equal(self.source.probe(send, self.f.relay.clock()["now"]), self.trial.active)
        expected = "SENT" if name == "limit" else "EXPIRED"
        code = self.gate.transmit(send, key)
        equal(code, expected)
        if code == "SENT":
            equal(self.sends, 1)
            sent, = self.f.sent
            check(self.f.check(raw, sent), "limit delivery")
            self.rows.append(dict(action="forward", ingress=len(raw), egress=len(sent), delivered=True))
        else:
            equal(self.effects(), (1, 0, 0, 0))
            self.rows.append(dict(action="block", phase=name, egress=0,
                                  ticket=True, ingress=False, code=code))


def run(worker, case, descriptors):
    drop_privileges()
    check(worker in ("python", "go") and case in (*CASES, "limit", "late"), "unexpected case")
    program = ([sys.executable, "-I", "-B", HERE.parent/"bootstrap-006"/"recovery_worker.py"]
               if worker == "python" else ["/usr/local/bin/portlab", "-test.run=^TestRecoveryWorker$"])
    rows = load(PORT/"cases.json")["cases"][30:40]
    equal([rows[k]["id"] for k in (1, 5)], [32, 36])
    with ExitStack() as stack:
        circuit = Circuit(Path(case+".pcap"), descriptors, stack)

        def restrict(event, args):
            if event.startswith("socket.") or event in ("os.exec", "os.fork", "os.system"):
                raise RuntimeError("only prebound Ethernet descriptors")
            if event == "subprocess.Popen":
                check([str(arg) for arg in args[1]] == list(map(str, program)), "unexpected child")

        sys.addaudithook(restrict)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        trial = Trial(root/"trial", program, rows)
        fixture = stack.enter_context(Linked(trial.home/"relay", trial.row, circuit))
        fixture.relay.ports = {B: Output(fixture)}
        result = Deadlines(trial, fixture).run(case)
        return dict(decisions=result, frames=circuit.frames,
                    profile=fixture.relay.core.profile.hex())


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1], sys.argv[2], sys.argv[3:])))
