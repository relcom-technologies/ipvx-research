"""One independently polling relay path. No knowledge of the delivery mode."""
import json
import os
from pathlib import Path
import select
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from query15 import Pending, require
from worker14 import receive, setup


def measure(path, fd, send, origin):
    path.origin = origin
    path.controls = []
    samples = []
    pending = None
    for k in range(38):
        due = (50+100*k)*1_000_000
        # Poll for incoming bytes before timing out a request. Run only one
        # action at a time, and never install between two probes of a pair.
        while True:
            ask = pending.next_ns if pending else None
            wake = due if ask is None else min(due, ask)
            timeout = max(0, (wake-path.elapsed())/1_000_000_000)
            if select.select([fd], [], [], timeout)[0]:
                # Mark receipt before checking the response against the
                # pending identity. Keep both checks in the measured latency.
                raw = receive(fd, 1003)
                received = path.elapsed()
                if not path.controls:
                    require(raw[14:18] in (b"IXD4", b"IXU2"), "first control")
                    path.control(raw)
                    if path.controls[-1]["guard"] == "UNAVAILABLE":
                        pending = Pending(path)
                else:
                    require(pending and pending.queries, "no pending request")
                    pending.install(path, raw)
                path.controls[-1]["received_ns"] = received
            elif ask is not None and path.elapsed() >= ask:
                pending.send(path, send)
            elif path.elapsed() >= due:
                break
        for src in (1, 2):
            start = path.elapsed()
            path.tick(3000+start//1_000_000)
            outcome = path.probe(src)
            done = path.elapsed()
            sink = path.sent.stamp-origin if outcome == "SENT" else None
            samples.append(dict(start_ns=start, sink_ns=sink, done_ns=done))
            require(done <= 4_400_000_000, "trial overrun")
    return dict(path=path.result(), controls=path.controls, samples=samples,
                queries=pending.queries if pending else [])


def serve(writer):
    fd = sys.stdin.fileno()

    def transmit(frame):
        require(len(frame) == 115 and os.write(writer, frame) == 115, "request pipe")

    config = json.loads(receive(fd, 16384))
    second = bytes.fromhex(config["second"])
    retain = config["retain"]
    with setup(config) as path:
        del config
        path.tick(3000)
        require(path.reader.update(second) == "INSTALLED", "initial update")
        path.cache = second if retain else None
        del second
        path.release()
        path.renew()
        print("READY", flush=True)
        start = receive(fd, 8)
        require(len(start) == 8, "origin")
        report = measure(path, fd, transmit, int.from_bytes(start, "big"))
    # Close the bounded request channel before writing the much larger
    # audit record. The issuer drains all query pipes until EOF.
    os.close(writer)
    raw = json.dumps(report, separators=(",", ":"), allow_nan=False).encode()
    sys.stdout.buffer.write(len(raw).to_bytes(4, "big")+raw)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    serve(int(sys.argv[1]))
