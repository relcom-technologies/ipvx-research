"""STREAM-004 Python endpoint on the two admitted STREAM-003 channels."""
import base64
import hmac
import json
import os
from pathlib import Path
import resource
import select
import socket
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-003")]
from endpoint import BATCH, CHUNK, FILE, Receiver, config_lanes, key, pattern, require, source_digest
from policy import Gate


def notice(link, raw):
    require(len(raw) == 415 and raw[:4] == b"IXR4")
    frame = link.ethernet+raw
    return frame+hmac.digest(link.link_key, frame, "sha256")


def extract(link, frame):
    require(len(frame) == 461 and hmac.compare_digest(frame, notice(link, frame[14:-32])))
    return frame[14:-32]


class Worker:
    def __init__(self, config, file):
        self.sender = config["Source"] == 2
        self.lanes = config_lanes(config)
        self.total = config["Total"]
        require(self.total == 40961 and config["Node"] == 2
                and config["Profile"] in ("STREAM-004", "STREAM-005"))
        self.echo = config["Profile"] == "STREAM-005"
        self.digest = key(config["Hash"])
        self.origin = config["Origin"]
        self.receiver = None if self.sender else Receiver(file, self.total, self.digest)
        if self.sender:
            require(source_digest(self.total) == self.digest)
        pair = tuple(key(c) for c in config["Pair"])
        require(pair == tuple(lane.tx.context for lane in self.lanes))
        self.gate = Gate(config["Source"], pair, bytes.fromhex(config["Base"]), key(config["Public"]))
        self.base = bytes.fromhex(config["Initial"])
        require(self.gate.install(self.base) == "base")
        self.update = None
        self.events = {}
        self.samples = []
        self.position = 0
        self.pending = None
        self.start = None
        for lane in self.lanes:
            lane.sock = socket.socket(fileno=lane.fd)
            require(lane.sock.family == socket.AF_PACKET and lane.sock.type == socket.SOCK_RAW)
            require(lane.sock.getsockname()[:2] == (f"r2p{lane.peer}", 0x88b6))
            lane.sock.setblocking(False)

    def now(self):
        return time.monotonic_ns()//1000-self.origin

    def live(self, lane):
        require(0 <= self.now() < lane.until)

    def send(self, lane, frame, *, admin=False):
        self.live(lane)
        require(self.gate.allowed or admin and self.update is not None and
                frame == notice(lane.tx, self.update))
        require(lane.sock.send(frame) == len(frame))
        lane.tx.record(frame)

    def read(self, lane):
        require(select.select([lane.sock], [], [], 2)[0])
        self.live(lane)
        raw, origin = lane.sock.recvfrom(1515)
        require(origin[:3] == (f"r2p{lane.peer}", 0x88b6, socket.PACKET_HOST))
        require(len(self.samples) < 100)
        self.samples.append(dict(us=self.now(), raw=base64.b64encode(raw).decode("ascii")))
        return raw

    def data(self, lane):
        require(self.gate.allowed)
        raw = self.read(lane)
        result = lane.rx.unseal(self.total, raw)
        self.live(lane)
        lane.rx.record(raw)
        return result

    def install(self, raw):
        if self.update is not None:
            require(raw == self.update and self.gate.revision == 2)
            return "duplicate"
        status = self.gate.install(raw)
        self.events["observed"] = self.now()
        self.update = raw
        return status

    def act(self, cmd):
        op = cmd["Op"]
        if op == "start":
            require(self.start is None)
            for lane in self.lanes:
                lane.grant(cmd["Until"], self.now())
            self.start = self.now()
            return "ok"
        require(self.start is not None)
        for link in self.lanes:
            self.live(link)
        if op == "install":
            require(self.sender and self.update is None)
            return self.install(bytes.fromhex(cmd["Raw"]))
        if op == "probe":
            before = self.gate.allowed
            try:
                self.gate.install(self.base)
            except ValueError:
                require(self.gate.allowed == before and self.gate.revision == 2)
                return "allowed" if self.gate.allowed else "denied"
            raise ValueError("accepted stale projection")
        if op == "finish":
            require(self.gate.revision == 2)
            if self.gate.allowed and self.position < self.total and self.echo:
                require(self.sender or not self.receiver.verified)
            elif self.gate.allowed:
                require(self.position == self.total and self.pending is None)
                require(self.sender or self.receiver.verified)
            else:
                require(self.position < self.total)
            return self.save()
        lane = self.lanes[cmd["Lane"]]
        if op == "announce":
            require(self.sender and self.update is not None)
            self.send(lane, notice(lane.tx, self.update), admin=True)
            return "ok"
        if op == "update":
            require(not self.sender)
            frame = self.read(lane)
            status = self.install(extract(lane.rx, frame))
            lane.rx.record(frame)
            if self.echo:
                require(status != "duplicate")
                other = self.lanes[1-lane.id]
                self.send(other, notice(other.tx, self.update), admin=True)
            return status
        if not self.gate.allowed:
            return "denied"
        first = cmd["First"]
        end = min(first+BATCH, self.total)
        require(first == self.position and first < end)
        if op == "send":
            require(self.sender and self.pending is None)
            for pos in range(first, end, CHUNK):
                payload = pattern(pos, min(CHUNK, end-pos))
                self.send(lane, lane.tx.seal(self.total, first, pos, payload))
            self.pending = (lane.id, first)
        elif op == "receipt":
            require(self.sender and self.pending == (lane.id, first))
            require(self.data(lane) == (first, end, self.digest if end == self.total else b""))
            self.position, self.pending = end, None
        elif op == "deliver":
            require(not self.sender)
            for pos in range(first, end, CHUNK):
                start, offset, plain = self.data(lane)
                require((start, offset) == (first, pos))
                self.live(lane)
                body = self.receiver.accept(lane.id, self.now(), start, offset, plain)
                require((body is None) == (pos+CHUNK < end))
            require(self.receiver.frontier == end and self.receiver.duplicates == 0)
            self.position = end
            self.send(lane, lane.tx.seal(self.total, first, end, body))
        else:
            raise ValueError("unknown step")
        return "ok"

    def save(self):
        end = self.now()
        usage = resource.getrusage(resource.RUSAGE_SELF)
        status = "complete" if self.gate.allowed else "revoked"
        if self.echo and self.gate.allowed and self.position < self.total:
            status = "incomplete"
        report = dict(node=2, status=status, events=self.events, start_us=self.start, end_us=end,
                      user_us=int(usage.ru_utime*1e6), system_us=int(usage.ru_stime*1e6),
                      rss_kib=usage.ru_maxrss, bytes=self.position, duplicates=0, samples=self.samples,
                      ports=[lane.report() for lane in self.lanes])
        if status == "complete":
            report["digest"] = self.digest.hex()
        for lane in self.lanes:
            lane.sock.close()
        with open("node-2.json", "x", encoding="ascii") as output:
            json.dump(report, output, separators=(",", ":"))
        return status


def main():
    require(Path.cwd() == Path("/tmp") and os.getuid() == 0)
    flags = dict(s.split(":", 1) for s in Path("/proc/self/status").read_text().splitlines() if ":" in s)
    require(all(int(flags[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh")))
    require(int(flags["NoNewPrivs"]) == 1)
    cfg = json.loads(sys.stdin.buffer.readline(16384))
    file = None if cfg["Source"] == 2 else open(FILE, "x+b", buffering=0)
    try:
        worker = Worker(cfg, file)
        print("READY", flush=True)
        for _ in range(80):
            command = json.loads(sys.stdin.buffer.readline(4096))
            status = worker.act(command)
            print(json.dumps(dict(status=status, us=worker.now(), revision=worker.gate.revision,
                                  bytes=worker.position), separators=(",", ":")), flush=True)
            if command["Op"] == "finish":
                return
        raise ValueError("too many steps")
    finally:
        if file is not None:
            file.close()


if __name__ == "__main__":
    main()
