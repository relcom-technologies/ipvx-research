"""Exercise the application layer locally. No BCP transport or network I/O."""
import hashlib
import json
from pathlib import Path
import platform
import resource
import shutil
import sys
import tempfile
import time

from file_transfer import FileReceiver, FileSender, PAGE
from transfer import CHUNK, HEADER, MAX, WINDOW, message_id, need


def generate(path, size):
    block = bytes(range(251))*4096
    total = hashlib.sha256()
    with path.open("xb") as stream:
        for pos in range(0, size, len(block)):
            data = block[:size-pos]
            need(stream.write(data) == len(data), "short source write")
            total.update(data)
    return total.digest()


def transfer(sender, receiver, *, progress):
    now = attempts = peak_pending = peak_flight = 0
    size = sender.manifest[1]
    lost = {9*CHUNK: "data", size//(2*CHUNK)*CHUNK: "ack"}
    retry = {}
    report = 100_000_000
    while not sender.complete:
        batch = sender.poll(now)
        if not batch:
            need(sender.flight, "stalled")
            now = min(deadline for _, deadline in sender.flight.values())
            continue
        peak_flight = max(peak_flight, len(sender.flight))
        need(len(sender.flight)+len(sender.acked) <= WINDOW, "flight bound")
        pause = False
        for raw in reversed(batch):
            attempts += 1
            pos = HEADER.unpack_from(raw)[5]
            msg = message_id(raw)
            drop = lost.pop(pos, None)
            if drop:
                retry[pos] = msg
                if drop == "data":
                    continue
            elif pos in retry:
                need(retry.pop(pos) == msg, "changed retry")
            ack = receiver.accept(raw)
            peak_pending = max(peak_pending, len(receiver.pending))
            if drop == "ack":
                pause = True
                continue
            sender.receipt(msg, ack)
        if pause:
            sender.paused = True
            now += 1_100
            need(not sender.poll(now), "sent during pause")
            sender.paused = False
        if progress and sender.base >= report:
            print(sender.base, file=sys.stderr, flush=True)
            report += 100_000_000
        now += 1
    count = (size+CHUNK-1)//CHUNK
    need(not lost and not retry and attempts == count+2, "loss accounting")
    need(receiver.complete and not receiver.pending and peak_pending < WINDOW, "receiver")
    return dict(records=count, attempts=attempts, lost_data=1, lost_ack=1,
                pause_logical_ms=1_100, max_pending=peak_pending, max_flight=peak_flight)


def exercise(size, *, progress=False):
    need(type(size) is int and 8193 <= size <= MAX, "exercise size")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        need(shutil.disk_usage(root).free >= 2*size+2**30, "free space")
        source, target = root/"source", root/"destination"
        expected = generate(source, size)
        with source.open("rb") as file:
            sender = FileSender(b"public stream 01", file)
            need(sender.manifest[2] == expected, "source digest")
            with FileReceiver(*sender.manifest, target=target) as receiver:
                start = time.monotonic_ns()
                result = transfer(sender, receiver, progress=progress)
                elapsed = time.monotonic_ns()-start
                need(receiver.result() == target, "publication")
            with target.open("rb") as saved:
                actual = hashlib.file_digest(saved, "sha256").digest()
        need(expected == actual and target.stat().st_size == size, "output mismatch")
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return dict(result, bytes=size, source_sha256=expected.hex(), saved_sha256=actual.hex(),
                    loop_elapsed_ns=elapsed, page_bytes=PAGE, index_bytes=len(sender.data.pages),
                    process_peak_rss_bytes=peak*(1 if sys.platform == "darwin" else 1024),
                    python=platform.python_version(), system=platform.system(), machine=platform.machine(),
                    network=False, encrypted=False, layer="STREAM-001")


if __name__ == "__main__":
    print(json.dumps(exercise(MAX, progress=True), sort_keys=True, indent=2))
