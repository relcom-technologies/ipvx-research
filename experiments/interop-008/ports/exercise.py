"""Supervise two framed file endpoints and twelve C99 relay instances offline."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from fixture import BATCH, CASES, CHUNK, FILES, PACKET, PCAP, TOTAL, config, fixtures, payload, require
from check_frames import audit, check
from transit import Transit, build_library


def build(directory):
    sources = ["peer.go", "wire.go", "object.go", "switch.go", "grant.go"]
    for name in sources:
        src = HERE if name == "peer.go" else HERE.parents[1]/"stream-002"
        shutil.copyfile(src/name, directory/name)
    env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOWORK="off")
    for args in (["vet"], ["build", "-o", "peer"]):
        subprocess.run(["go", *args, *sources], cwd=directory, env=env, check=True, timeout=120)
    return directory/"peer", build_library(directory)


@contextmanager
def bounded():
    def stop(*_):
        raise TimeoutError("no response from local endpoint")

    handler = signal.signal(signal.SIGALRM, stop)
    signal.alarm(20)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, handler)


class Worker:
    def __init__(self, process):
        self.process = process

    def write(self, **fields):
        line = json.dumps(fields, separators=(",", ":"), allow_nan=False).encode()+b"\n"
        require(len(line) <= 65536, "command limit")
        require(self.process.stdin.write(line) == len(line), "short command")
        self.process.stdin.flush()

    def read(self):
        result = self.process.stdout.readline(65537)
        require(len(result) <= 65536 and result.endswith(b"\n"), "invalid reply")
        return json.loads(result)

    def request(self, **fields):
        self.write(**fields)
        return self.read()

    def finish(self, now):
        require(self.request(op="finish", now=now) == {"done": True}, "completion")
        self.exited()

    def exited(self):
        self.process.stdin.close()
        require(self.process.wait(timeout=5) == 0 and not self.process.stdout.read(1), "worker exit")


@contextmanager
def worker(go, directory, source, sending, setup, auto=False, *, receive7=False, auto7=False,
           file_mode=False):
    is_go = (source == "go") == sending
    command = [go] if is_go else [sys.executable, "-I", "-B", HERE/"peer.py"]
    mode = "send" if sending else "receive"
    if auto:
        require(sending, "only the sender supports auto mode")
        mode = "auto"
    if receive7:
        require(not sending, "only the receiver supports receive7 mode")
        mode = "receive7"
    if auto7:
        require(not sending and not receive7, "select just one receiver clock")
        mode = "auto7"
    if file_mode:
        require(not (auto or receive7 or auto7), "select just one file mode")
        mode = "file-send" if sending else "file-receive"
    with subprocess.Popen([*command, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env={}, cwd=directory) as process:
        try:
            peer = Worker(process)
            require(peer.request(**setup) == {"ready": True}, f"unable to initialize {mode}")
            yield peer
        finally:
            if process.poll() is None:
                process.kill()


class Pair:
    def __init__(self, tools, directory, source, label, resources, wrong_digest=False, hop=None,
                 outage=None, auto=False, clock=None, *, receive7=False, auto7=False):
        go, library = tools
        paths, keys = fixtures(source, label)
        self.paths = paths
        self.transit = resources.enter_context(Transit(library, TOTAL, paths, hop=hop,
                                                       outage=outage, clock=clock))
        self.tx_dir, self.rx_dir = (Path(directory)/name for name in ("tx", "rx"))
        for path in (self.tx_dir, self.rx_dir):
            path.mkdir(mode=0o700)
        self.tx = resources.enter_context(worker(go, self.tx_dir, source, True,
                                                  config(source, True, paths, keys), auto=auto))
        setup = config(source, False, paths, keys)
        if wrong_digest:
            other = "go" if source == "python" else "python"
            setup["sha256"] = FILES[other][1]
        self.rx = resources.enter_context(worker(go, self.rx_dir, source, False, setup,
                                                 receive7=receive7, auto7=auto7))
        self.capture = bytearray(PCAP)

    def route(self, lane, side, at, frame):
        edges = self.transit.route(lane, side, at, bytes.fromhex(frame))
        require(len(edges) == 7, "path length")
        for raw in edges:
            self.capture.extend(PACKET.pack(*divmod(at, 1_000_000), len(raw), len(raw)))
            self.capture.extend(raw)
        return edges[-1].hex()

    def renew(self, now=2_000_000, until=6_000_000):
        for peer in (self.tx, self.rx):
            grant = peer.request(op="grant", lane=1, now=now, until=until)
            require(grant == {"granted": True}, "grant renewal")
        self.transit.renew(1, now, until)

    def send(self, lane, at):
        batch = self.tx.request(op="send", now=at)
        require(batch.get("lane") == lane and 1 <= len(batch["frames"]) <= 8, "DATA batch")
        return [self.route(lane, 0, at, frame) for frame in batch["frames"]]

    def deliver(self, lane, at, frames):
        return self.rx.request(op="data", lane=lane, now=at+1, frames=frames)


def exchange(pair, source, fault):
    first, at, lane, accepted, compared = 0, 1000, 0, 0, 0
    cut = 20480 if fault == "prefix7" else 40960
    while first < TOTAL:
        end = min(first+BATCH, TOTAL)
        loss = first == cut and lane == 0
        partial = loss and fault == "prefix7"
        retry = first == cut and lane == 1
        frames = pair.send(lane, at)
        require(len(frames) == (end-first+CHUNK-1)//CHUNK, "DATA count")
        response = pair.deliver(lane, at, frames[:-1] if partial else frames)
        cursor = end-CHUNK if partial else end
        duplicates = (7 if fault == "prefix7" else 1) if retry else 0
        require(response.get("p") == response.get("f") == cursor
                and response["matches"] == duplicates, "receiver cursor or comparison")
        if retry:
            compared = 7*CHUNK if fault == "prefix7" else end-first
        ack = response["ack"]
        require(bool(ack) == (not partial), "ACK boundary")
        if ack:
            reverse = pair.route(lane, 1, at+1, ack)
        if loss:
            if fault == "final":
                pair.renew()
                at += 5_000_000
            else:
                at += 1_000_000
            require(pair.tx.request(op="timeout", now=at) == {"lane": 1}, "timeout")
            lane = 1
            continue
        receipt = pair.tx.request(op="ack", lane=lane, now=at+1, frame=reverse)
        want = FILES[source][1] if end == TOTAL else ""
        require(receipt == dict(end=end, digest=want), "sender did not accept the receiver ACK")
        first, at, accepted = end, at+1000, accepted+1
    require(lane == 1 and accepted == 5, "incomplete trial")
    pair.tx.finish(at)
    pair.rx.finish(at)
    return accepted, compared


def trial(tools, source, fault, directory, hop=None):
    label = os.urandom(16)
    with (directory/"attempts.jsonl").open("a") as log:
        print(json.dumps(dict(sender=source, fault=fault, label=label.hex())), file=log)
    stem = f"{source}-{fault}"
    with tempfile.TemporaryDirectory() as work:
        with bounded(), ExitStack() as children:
            pair = Pair(tools, work, source, label, children, hop=hop)
            try:
                acks, compared = exchange(pair, source, fault)
            finally:
                with (directory/f"{stem}.partial").open("xb") as output:
                    output.write(pair.capture)
        file = pair.rx_dir/"received"
        require(not any(pair.tx_dir.iterdir()) and list(pair.rx_dir.iterdir()) == [file],
                "unexpected endpoint files")
        with file.open("rb") as stream:
            data = stream.read(TOTAL+1)
        require(data == payload(source), "reopened file content")
    raw = bytes(pair.capture)
    result = dict(sender=source, fault=fault, label=label.hex(), accepted_acks=acks,
                  compared_bytes=compared, file_sha256=sha256(data).hexdigest(),
                  trace=audit(raw, source, fault, label))
    (directory/f"{stem}.partial").rename(directory/f"{stem}.pcap")
    return result


def run(directory):
    directory.mkdir()
    with tempfile.TemporaryDirectory() as work:
        tools = build(Path(work))
        rows = []
        for source, fault in CASES:
            row = trial(tools, source, fault, directory)
            print(source, fault, row["trace"]["edges"], row["file_sha256"], flush=True)
            rows.append(row)
    with (directory/"results.json").open("x") as output:
        json.dump(rows, output, indent=2, sort_keys=True)
        output.write("\n")
    require(check(directory) == 1204, "incomplete set of captures")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: exercise.py NEW_OUTPUT_DIRECTORY")
    run(Path(sys.argv[1]))
