"""STREAM-014. Open two IXO3 paths, cut site C, then observe file recovery."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from sites import Sites, TOTAL
from audit_bulk import BATCH, CHUNK, EXTENDED, GRANT, require

sys.path.insert(0, str(HERE.parent/"stream-012"))
from run12 import BothClocks, save
from exercise import bounded, worker
from fixture import config
from outage import Capture
from transit import Transit


def public_files():
    raw = (HERE.parent/"stream-013"/"cases.json").read_bytes()
    require(sha256(raw).hexdigest() == "1d24f08e6b36c61901a1f857e7c96c0361684f6d4be6c3879e97b6507e6213d1",
            "public input revision")
    return {1: raw[:TOTAL], 2: raw[-TOTAL:]}


def write_new(path, data):
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(data)


def setup(source, sending, digest, paths, ends):
    language = "python" if source == 2 else "go"
    lanes = config(language, sending, paths, ends)["lanes"]
    return dict(op="init", total=TOTAL, sha256=digest, source=source, lanes=lanes)


class Controller(BothClocks):
    def __init__(self, lab):
        super().__init__(lab.fault)
        self.lab = lab
        self.lost = self.refresh = None
        self.compared = self.frontier = 0

    def start(self, pair):
        self.origin = time.monotonic_ns()
        self.lab.start_clock(self.now)
        pair.rx.write(op="start")
        pair.tx.write(op="start")

    def hop(self, a, b, raw):
        require(self.lab.up_link(a, b), "crossing a disconnected link")
        return raw

    def disconnect(self, frame):
        require(self.lost is None and not self.lab.offline, "repeated interruption")
        self.lost = frame
        self.timing["stopped"] = self.now()
        self.lab.cut()
        require(self.lab.offline and self.now() < GRANT, "late or incomplete cut")

    def renew(self, pair):
        # Observer.event calls this at 2.5 s while awaiting sender output.
        require(self.case == "final" and self.lost is not None and self.refresh is None,
                "unexpected refresh")
        self.refresh = self.now()
        require(self.lab.extend() == EXTENDED, "refresh denied")
        super().renew(pair)

    def receive(self, pair, lane, frame):
        # STREAM-012's final position is 40,961. This file ends two full
        # chunks after offset 40,960. Keep the receiver's input open to exit.
        sent = self.now()
        pair.rx.write(op="data", lane=lane, frames=[frame])
        result = self.read(pair, sent)
        require(result["op"] == "data" and result["lane"] == lane, "receiver event")
        if result["p"] == TOTAL:
            require(result["ack"], "missing final ACK")
            if lane == 0:
                require(self.read(pair)["op"] == "sealed", "missing seal")
            else:
                require(self.read(pair)["op"] == "closed" and self.read(pair) == {"done": True},
                        "unconfirmed receiver close")
                proc = pair.rx.process
                require(proc.wait(timeout=1) == 0, "receiver exit")
                self.exited = self.now()
                require(proc.stdout.read(1) == b"", "extra receiver output")
        return result

    def send_batch(self, pair, capture, lane, first, end, interrupted):
        event = self.event(pair)
        require(event["op"] == "batch" and event["lane"] == lane and event["first"] == first,
                "sender batch")
        for pos, frame in zip(range(first, end, CHUNK), event["frames"], strict=True):
            if interrupted and self.case == "prefix7" and pos == 29_440:
                self.disconnect(frame)
                continue
            data = capture.route(pair, lane, 0, self.now(), frame)
            result = self.receive(pair, lane, data)
            repeated = pos < self.frontier
            self.compared += CHUNK if repeated else 0
            self.frontier = max(self.frontier, pos+CHUNK)
            ack = result["ack"]
            require(result["p"] == pos+CHUNK and result["f"] == self.frontier and
                    result["matches"] == int(repeated) and bool(ack) == (pos+CHUNK == end),
                    "receiver storage or ACK boundary")
            if ack:
                if interrupted and self.case == "final":
                    self.disconnect(ack)
                    continue
                reply = capture.route(pair, lane, 1, self.now(), ack)
                pair.tx.write(op="ack", lane=lane, frame=reply)

    def exchange(self, pair, capture, digest):
        self.start(pair)
        final = self.case == "final"
        cut = 40_960 if final else 20_480
        for first in range(0, TOTAL, BATCH):
            end = min(first+BATCH, TOTAL)
            if first == cut:
                self.send_batch(pair, capture, 0, first, end, True)
                require(self.lost and self.lab.offline, "missing cut")
                if final:
                    event = self.event(pair)
                    require(event["op"] == "granted" and event["lane"] == 1 and
                            event["until"] == EXTENDED and self.refresh is not None and
                            self.now() < min(GRANT, self.refresh+500_000), "worker renewal")
            # Only observe the next batch. The sender decides when to switch.
            self.send_batch(pair, capture, int(first >= cut), first, end, False)
            event = self.event(pair)
            require(event["op"] == "accepted" and event["end"] == end and
                    event["digest"] == (digest if end == TOTAL else ""), "sender receipt")
        require(self.event(pair) == {"done": True}, "sender completion")
        self.timing["finished"] = self.now()
        pair.tx.exited()
        self.receiver_finished(pair)
        require((self.compared, capture.edges) == ((2560, 287) if final else (8960, 322)),
                "comparison or ingress count")


def transfer(tools, case, work, observer, payload, digest, paths, ends):
    go, library = tools
    source = observer.lab.source
    language = "python" if source == 2 else "go"
    tx, rx = work/"tx", work/"rx"
    for folder in (tx, rx):
        folder.mkdir(mode=0o700)
    write_new(tx/"input", payload)
    with (case/"bulk.pcap").open("xb") as stream, ExitStack() as stack:
        capture = Capture(stream, observer.hop, observer.now)
        transit = stack.enter_context(Transit(library, TOTAL, paths, hop=capture.receive, clock=observer.now))
        pair = SimpleNamespace(transit=transit)
        for sending, folder in ((True, tx), (False, rx)):
            init = setup(source, sending, digest, paths, ends)
            port = stack.enter_context(worker(go, folder, language, sending, init, file_mode=True))
            if sending:
                pair.tx = port
            else:
                pair.rx = port
        observer.exchange(pair, capture, digest)

    for path in (tx/"input", rx/"received"):
        require(list(path.parent.iterdir()) == [path] and not path.is_symlink() and path.is_file(),
                "unexpected worker files")
        with path.open("rb") as stream:
            require(stream.read(TOTAL+1) == payload, "reopened file mismatch")


def trial(tools, directory, source, fault, payload, seen):
    from verify14 import read

    case = directory/f"{source}-{fault}"
    case.mkdir(mode=0o700)
    row = dict(source=source, fault=fault, sha256=sha256(payload).hexdigest())
    observer = None
    stage = "opening"
    try:
        with bounded():
            with ExitStack() as stack:
                lab = Sites(source, fault, stack)
                stack.callback(save, case/"control.json", lab.report)
                stack.callback(write_new, case/"control.pcap", lab.capture)
                paths, ends = lab.admit(payload)
                observer = Controller(lab)
                row.update(timing=observer.timing, receiver=observer.receiver)
                stage = "transfer"
                work = stack.enter_context(tempfile.TemporaryDirectory())
                transfer(tools, case, Path(work), observer, payload, row["sha256"], paths, ends)
                row.update(lost=observer.lost, exit_us=observer.exited)
                save(case/"trial.json", row)
            stage = "replay"
            return read(directory, source, fault, seen=seen)
    except BaseException as error:
        if observer is not None:
            row.update(lost=observer.lost, exit_us=observer.exited)
        save(case/"stopped.json", dict(stage=stage, error=type(error).__name__, partial=row))
        raise


def series(go, library, directory):
    require(all(path.is_absolute() and path.is_file() for path in (go, library)), "absolute tool paths")
    inputs = public_files()
    directory.mkdir(mode=0o700)
    for source, payload in inputs.items():
        write_new(directory/f"input-{source}", payload)
    seen = set()
    for source in (2, 1):
        for fault in ("prefix7", "final"):
            print(source, fault, flush=True)
            result = trial((go, library), directory, source, fault, inputs[source], seen)
            print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage: run14.py ABSOLUTE_GO_PEER ABSOLUTE_C_RELAY NEW_DIRECTORY")
    series(*(Path(name) for name in sys.argv[1:]))
