"""A serial local path, with an issuer control pipe independent of DATA creation."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-011")]
from path11 import PathLab
from notice14 import NoticeReader, require
from delta14 import attempt


def read_exact(fd, size, deadline):
    parts = bytearray()
    while len(parts) < size:
        remaining = max(0, deadline-time.monotonic())
        require(remaining and select.select([fd], [], [], remaining)[0], "pipe timeout")
        block = os.read(fd, size-len(parts))
        require(block, "pipe closed")
        parts.extend(block)
    return bytes(parts)


def receive(fd, limit):
    deadline = time.monotonic()+15
    size = int.from_bytes(read_exact(fd, 2, deadline), "big")
    require(0 < size <= limit, "record size")
    return read_exact(fd, size, deadline)


class TimedSink(list):
    """The memory link calls append once per outbound frame."""
    def append(self, item):
        self.stamp = time.monotonic_ns()
        super().append(item)


class LivePath(PathLab):
    @contextmanager
    def observation(self, send, now, *, trusted):
        if self.reader is None:
            self.reader = NoticeReader(self.relay, self.local)
        yield self.reader.observe()

    def elapsed(self):
        return time.monotonic_ns()-self.origin

    def control(self, frame):
        received = self.elapsed()
        self.tick(3000+received//1_000_000)
        extra = {}
        if frame[14:18] == b"IXD4":
            restored = attempt(self.reader, frame, self.cache)
            verified = self.elapsed()
            extra["restored"] = restored.hex() if restored is not None else None
            reopen = restored is None
            if reopen:
                self.reader.reopen()
        elif frame[14:18] == b"IXN4":
            self.reader.notice(frame)
            verified = self.elapsed()
            reopen = not self.controls
            if reopen:
                self.reader.reopen()
        else:
            require(self.reader.update(frame) == "INSTALLED", "incomplete update")
            verified = self.elapsed()
            reopen = False
        state = self.reader.state()
        guard, _ = self.reader.observe()
        self.controls.append(dict(received_ns=received, verified_ns=verified,
                                  done_ns=self.elapsed(), frame=frame.hex(),
                                  reopened=reopen, guard=guard["code"], **state, **extra))

    def measure(self, fd, origin):
        self.origin = origin
        self.controls = []
        samples = []
        for k in range(38):
            due = (50+100*k)*1_000_000
            # Only the probe cadence is known here. Never wait for a particular
            # checkpoint or ask the driver what the next decision should be.
            while True:
                timeout = max(0, (due-self.elapsed())/1_000_000_000)
                if select.select([fd], [], [], timeout)[0]:
                    require(len(self.controls) < 3, "extra control")
                    self.control(receive(fd, 1003))
                elif self.elapsed() >= due:
                    break
            for src in (1, 2):
                start = self.elapsed()
                self.tick(3000+start//1_000_000)
                result = self.probe(src)
                done = self.elapsed()
                sink = self.sent.stamp-origin if result == "SENT" else None
                samples.append(dict(start_ns=start, sink_ns=sink, done_ns=done))
                require(done <= 4_400_000_000, "trial overrun")
        return dict(path=self.result(), controls=self.controls, samples=samples)


def setup(config):
    # All alternatives use the same lab device keys, initialized through
    # a private inherited pipe. Only public frames go to the trial log.
    keys = [Ed25519PrivateKey, X25519PrivateKey]
    actors = {n: tuple(k.from_private_bytes(bytes.fromhex(value))
                       for k, value in zip(keys, pair, strict=True))
              for n, pair in enumerate(config["actors"], 1)}
    p = LivePath(config["source"], config["relay"], bytes.fromhex(config["local"]), actors,
                 bytes.fromhex(config["enrollment"]), bytes.fromhex(config["votes"]))
    p.sent = TimedSink()
    return p


def serve():
    fd = sys.stdin.fileno()
    config = json.loads(receive(fd, 16384))
    second = bytes.fromhex(config["second"])
    retain = config["retain"]
    with setup(config) as p:
        del config
        p.tick(3000)
        require(p.reader.update(second) == "INSTALLED", "initial update")
        p.cache = second if retain else None
        del second
        p.release()
        p.renew()
        print("READY", flush=True)
        start = receive(fd, 8)
        require(len(start) == 8, "origin")
        report = p.measure(fd, int.from_bytes(start, "big"))
    raw = json.dumps(report, separators=(",", ":"), allow_nan=False).encode()
    sys.stdout.buffer.write(len(raw).to_bytes(4, "big")+raw)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    serve()
