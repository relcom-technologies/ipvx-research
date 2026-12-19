"""Run the predeclared STREAM-011 series on private pipes, never in CI."""
from contextlib import contextmanager
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
import platform
import secrets
import signal
import subprocess
import sys
import tempfile
import time

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
PORTS = HERE.parent/"interop-008"/"ports"
sys.path[:0] = [str(HERE), str(PORTS), str(HERE.parent/"stream-003")]
from fixture import BATCH, CHUNK, config, fixtures, require
from endpoint import ACK, DATA, Direction
import audit11

CASES = [(rx, case) for rx in ("go", "python") for case in ("retry", "quiet", "grant", "partial")]
BODY = shake_256(b"IPvX STREAM-008 two-chunk test").digest(43_520)
DIGEST = sha256(BODY).digest()
FRAGMENT = '{"op":"data","lane":1,"frames":['


def save(path, value):
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, sort_keys=True, indent=2, allow_nan=False)
        out.write("\n")


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate reply field")
    return result


@contextmanager
def guard():
    def stop(signum, frame):
        raise TimeoutError("receiver guard")

    old = signal.signal(signal.SIGALRM, stop)
    signal.alarm(12)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


class Neighbour:
    def __init__(self, path, keys):
        peer, node = path["nodes"][-2:]
        self.data = Direction(peer, node, DATA, 6, path["context"], path["forward"][-1],
                              AESGCM(keys["data"]))
        self.ack = Direction(node, peer, ACK, 0, path["context"], path["reverse"][-1],
                             AESGCM(keys["ack"]))

    def seal(self, position):
        raw = self.data.seal(len(BODY), position//BATCH*BATCH, position, BODY[position:position+CHUNK])
        self.data.record(raw)
        return raw.hex()

    def verify(self, position, answer):
        end = position+CHUNK
        if end != len(BODY) and end % BATCH:
            require(answer["ack"] == "", "premature ACK")
            return
        raw = bytes.fromhex(answer["ack"])
        value = self.ack.unseal(len(BODY), raw)
        self.ack.record(raw)
        require(value == (position//BATCH*BATCH, end, DIGEST if end == len(BODY) else b""),
                "unexpected ACK")


class Observer:
    def __init__(self, child, row):
        self.child = child
        self.row = row
        self.events = row["events"]
        self.origin = None

    def now(self):
        return (time.monotonic_ns()-self.origin)//1000

    def write(self, payload):
        fragment = isinstance(payload, str)
        line = (payload if fragment else json.dumps(payload, separators=(",", ":"))+"\n").encode()
        require(len(line) <= 65536, "command size")
        if payload == {"op": "start"}:
            self.origin = time.monotonic_ns()
            self.events.append(["in", 0, payload])
        elif self.origin is not None:
            self.events.append(["fragment" if fragment else "in", self.now(), payload])
        self.child.stdin.write(line)
        self.child.stdin.flush()

    def read(self, op=None):
        line = self.child.stdout.readline(65537)
        seen = self.now() if self.origin is not None else None
        require(len(line) <= 65536 and line.endswith(b"\n"), "partial or missing reply")
        reply = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
        if seen is not None:
            self.events.append(["out", seen, reply])
        if op is not None:
            require(reply.get("op") == op, "unexpected receiver event")
        return reply

    def wait(self, target):
        while (delay := target-self.now()) > 0:
            time.sleep(delay/1_000_000)

    def transfer(self, neighbour, lane, pos):
        self.write(dict(op="data", lane=lane, frames=[neighbour.seal(pos)]))
        result = self.read("data")
        require(result["lane"] == lane and result["p"] == pos+CHUNK and
                result["matches"] == lane and result["f"] == (len(BODY) if lane else pos+CHUNK),
                "receiver position")
        neighbour.verify(pos, result)

    def run(self):
        case = self.row["case"]
        source = "python" if self.row["receiver"] == "go" else "go"
        paths, keys = fixtures(source, bytes.fromhex(self.row["label"]))
        setup = config(source, False, paths, keys)
        setup.update(total=len(BODY), sha256=DIGEST.hex())
        primary, alternate = [Neighbour(p, k) for p, k in zip(paths, keys, strict=True)]
        self.write(setup)
        require(self.read() == {"ready": True}, "receiver initialization")
        self.write(dict(op="start"))
        for position in range(0, len(BODY), CHUNK):
            self.transfer(primary, 0, position)
        self.read("sealed")
        anchor = self.events[-1][1]
        if case != "grant":
            self.wait(3_200_000)
            self.write(dict(op="grant", lane=1, until=6_700_000 if case == "partial" else 7_500_000))
            self.read("granted")
        if case in ("partial", "retry"):
            self.wait(anchor+6_200_000)
            self.transfer(alternate, 1, 4*BATCH)
            if case == "partial":
                self.write(FRAGMENT)
            else:
                self.wait(anchor+6_400_000)
                self.transfer(alternate, 1, 4*BATCH+CHUNK)
        self.read("closed")
        terminal = self.read()
        # Do not signal EOF. Autonomous exit is part of the measurement.
        self.row["exit"] = self.child.wait(timeout=1)
        self.row["exit_us"] = self.now()
        require(self.child.stdout.read(1) == b"", "output after terminal status")
        require(terminal == ({"error": "STOP"} if case == "partial" else {"done": True}),
                "terminal status")


def trial(executable, receiver, case, directory):
    label = secrets.token_hex(16)
    row = dict(schema="STREAM-011/trial/1", receiver=receiver, case=case, label=label, events=[])
    stem = receiver+"-"+case
    cmd = [executable] if receiver == "go" else [sys.executable, "-I", "-B", PORTS/"peer.py"]
    try:
        with tempfile.TemporaryDirectory() as work, guard():
            with subprocess.Popen([*cmd, "auto7"], cwd=work, env={}, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                try:
                    Observer(child, row).run()
                finally:
                    if child.poll() is None:
                        child.kill()
            data = (Path(work)/"received").read_bytes()
            row.update(size=len(data), sha256=sha256(data).hexdigest())
            require(data == BODY, "reopened file")
        path = directory/(stem+".json")
        save(path, row)
        return audit11.audit(audit11.read(path))
    except BaseException as exc:
        save(directory/(stem+"-stopped.json"), dict(error=type(exc).__name__, partial=row))
        raise


def series(directory):
    directory.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work)/"peer"
        subprocess.run([sys.executable, "-I", "-S", "-B", HERE/"build.py", binary],
                       check=True, timeout=120)
        environment = dict(GOTOOLCHAIN="local", GOWORK="off", GOPROXY="off")
        version = subprocess.check_output(["go", "version"], env={**os.environ, **environment},
                                          timeout=10, text=True).strip()
        save(directory/"build.json", dict(go=version, python=platform.python_version(),
             cryptography=cryptography.__version__, go_sha256=sha256(binary.read_bytes()).hexdigest(),
             python_sha256=sha256((PORTS/"peer.py").read_bytes()).hexdigest()))
        for receiver, case in CASES:
            print(receiver, case, flush=True)
            print(json.dumps(trial(binary, receiver, case, directory), sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "usage: run.py NEW_DIRECTORY")
    series(Path(sys.argv[1]).absolute())
