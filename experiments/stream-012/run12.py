"""Two autonomous endpoint clocks and one deliberately interrupted test relay."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import tempfile
import time

import cryptography

HERE = Path(__file__).resolve().parent
PORTS = HERE.parent/"interop-008"/"ports"
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-011"), str(PORTS)]
import build
import audit12
from clock_trial import Observer
from exercise import Pair, bounded
from fixture import TOTAL, payload, require
from outage import Capture
from outage_relay import Outage
from transit import build_library


class BothClocks(Observer):
    def __init__(self, case):
        super().__init__()
        self.case = case
        self.receiver = []
        self.anchor = self.exited = None

    def start(self, pair):
        self.origin = time.monotonic_ns()
        pair.rx.write(op="start")
        pair.tx.write(op="start")

    def read(self, pair, sent=None):
        answer = pair.rx.read()
        self.receiver.append([sent, self.now(), answer])
        return answer

    def renew(self, pair):
        require(self.case in ("final", "delayed"), "unexpected renewal")
        grant = dict(op="grant", lane=1, until=6_700_000)
        self.timing["renewed"] = sent = self.now()
        pair.rx.write(**grant)
        response = self.read(pair, sent)
        require(response["op"] == "granted" and response["until"] == grant["until"],
                "receiver grant")
        pair.transit.renew(1, self.now(), grant["until"])
        pair.tx.write(**grant)

    def receive(self, pair, lane, frame):
        if self.case == "delayed" and lane == 1:
            # The capture already contains the last hop. Delay only the
            # application read, without changing either endpoint's clock.
            require(self.anchor is not None, "no primary final ACK")
            while (remaining := self.anchor+6_200_000-self.now()) > 0:
                time.sleep(remaining/1_000_000)
        sent = self.now()
        pair.rx.write(op="data", lane=lane, frames=[frame])
        result = self.read(pair, sent)
        require(result["op"] == "data" and result["lane"] == lane, "receiver event")
        if result["p"] == TOTAL:
            require(result["ack"], "missing final ACK")
            if lane == 0:
                require(self.read(pair)["op"] == "sealed", "missing anchor")
                self.anchor = self.receiver[-1][1]
            else:
                require(self.read(pair)["op"] == "closed" and self.read(pair) == {"done": True},
                        "unconfirmed receiver close")
                # Leave stdin open until the receiver exits. Its final ACK
                # is queued here until the local exit has been confirmed.
                proc = pair.rx.process
                require(proc.wait(timeout=1) == 0, "receiver exit")
                self.exited = self.now()
                require(proc.stdout.read(1) == b"", "extra receiver output")
        return result

    def receiver_finished(self, pair):
        require(self.exited is not None and pair.rx.process.returncode == 0, "receiver still live")


def save(path, record):
    with path.open("x", encoding="utf-8") as f:
        json.dump(record, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")


def trial(tools, source, case, directory):
    label = secrets.token_bytes(16)
    fault = "prefix7" if case == "prefix7" else "final"
    stem = f"{source}-{case}"
    controller = BothClocks(case)
    outage = Outage(fault)
    row = dict(schema="STREAM-012/trial/1", sender=source, case=case, fault=fault, label=label.hex(),
               timing=controller.timing, receiver=controller.receiver)
    capture_path = directory/(stem+".pcap")
    try:
        with tempfile.TemporaryDirectory() as work, bounded():
            with capture_path.open("xb") as stream, ExitStack() as children:
                capture = Capture(stream, None, controller.now)
                pair = Pair(tools, work, source, label, children, hop=capture.receive,
                            outage=outage, auto=True, clock=controller.now, auto7=True)
                accepted, compared = controller.exchange(pair, capture, outage, source)
            file = pair.rx_dir/"received"
            require(not any(pair.tx_dir.iterdir()) and list(pair.rx_dir.iterdir()) == [file],
                    "unexpected files")
            with file.open("rb") as f:
                contents = f.read(TOTAL+1)
            require(contents == payload(source), "reopened file")
        row.update(accepted_acks=accepted, compared_bytes=compared,
                   file_sha256=sha256(contents).hexdigest(), exit_us=controller.exited,
                   outage=outage.report)
        require(capture_path.stat().st_size < 500_000, "capture size")
        row["trace"] = controller.audit(capture_path.read_bytes(), source, fault, label)
        save(directory/(stem+".json"), row)
        return audit12.read(directory, source, case)
    except BaseException as exc:
        save(directory/(stem+"-stopped.json"),
             dict(error=type(exc).__name__, report=outage.report, partial=row))
        raise


def series(directory):
    directory.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work)/"peer"
        build.build(binary, extra_tests=(HERE/"sender_test.go",))
        library = build_library(Path(work))
        version = subprocess.check_output(["go", "version"], env=build.ENV,
                                          timeout=10, text=True).strip()
        save(directory/"build.json", dict(go=version, python=platform.python_version(),
             cryptography=cryptography.__version__, go_sha256=sha256(binary.read_bytes()).hexdigest(),
             python_sha256=sha256((PORTS/"peer.py").read_bytes()).hexdigest(),
             relay_sha256=sha256(library.read_bytes()).hexdigest()))
        for source in ("python", "go"):
            for case in ("prefix7", "final", "delayed"):
                print(source, case, flush=True)
                result = trial((binary, library), source, case, directory)
                print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "usage: run12.py NEW_DIRECTORY or --test-go")
    if sys.argv[1] == "--test-go":
        build.build(extra_tests=(HERE/"sender_test.go",))
    else:
        series(Path(sys.argv[1]).absolute())
