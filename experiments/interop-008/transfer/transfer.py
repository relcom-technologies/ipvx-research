"""One offline trial. The supervisor relays batches and injects one scripted loss."""
import argparse
from contextlib import contextmanager, ExitStack
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent
SHORT, LARGE = 40_961, 1_000_000_000
CHUNK, BATCH = 1280, 10_240
SEED = bytes(range(16))
HEADER = struct.Struct(">BIH")
REPORT = struct.Struct(">BIIB")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def build(directory):
    sources = ["peer.go", "wire.go", "object.go", "switch.go"]
    for name in sources:
        src = ROOT if name == "peer.go" else ROOT.parents[1]/"stream-002"
        shutil.copyfile(src/name, directory/name)
    env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOWORK="off")
    for args in (["vet"], ["build", "-o", "peer"]):
        subprocess.run(["go", *args, *sources], cwd=directory, env=env, check=True, timeout=120)
    return directory/"peer"


def command(language, go):
    return [go] if language == "go" else [sys.executable, "-I", "-B", ROOT/"peer.py"]


@contextmanager
def worker(args, directory):
    with subprocess.Popen(args, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            yield proc
            proc.stdin.close()
            require(not proc.stdout.read(1), "unexpected extra output")
            require(proc.wait(timeout=10) == 0, "peer failed")
        finally:
            if proc.poll() is None:
                proc.kill()


@contextmanager
def deadline():
    def stop(*_):
        raise TimeoutError("local transfer exceeded 180 seconds")

    previous = signal.signal(signal.SIGALRM, stop)
    signal.alarm(180)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def read(peer, n):
    raw = peer.stdout.read(n)
    require(len(raw) == n, "short peer output")
    return raw


def write(peer, raw):
    peer.stdin.write(raw)
    peer.stdin.flush()


def relay(tx, rx, size, fault):
    opening = read(tx, 36)
    total, digest = struct.unpack(">I32s", opening)
    require(total == size, "opening length")
    write(rx, opening)
    cut = (total//(2*BATCH) if fault == "prefix7" else (total-1)//BATCH) * BATCH
    overlap = 7*CHUNK if fault == "prefix7" else total-cut
    expected_matches = (overlap+CHUNK-1)//CHUNK
    observed = sha256()
    acks = final_acks = matches = 0
    lane = first = 0
    retry = None
    while first < total:
        end = min(first+BATCH, total)
        header = read(tx, HEADER.size)
        require(HEADER.unpack(header) == (lane, first, end-first), "batch shape or lane")
        payload = read(tx, end-first)
        repeated = retry is not None
        if repeated:
            require(payload == retry, "retransmitted bytes changed")
        else:
            observed.update(payload)
        loss = first == cut and lane == 0
        data = payload[:overlap] if loss else payload
        write(rx, HEADER.pack(lane, first, len(data)) + data)
        # This telemetry belongs to the supervisor. The sender gets only an
        # ACK (including a digest at EOF) or a synthetic timeout.
        ready, p, f, duplicates = REPORT.unpack(read(rx, REPORT.size))
        require((p, f) == (first+len(data), first+len(data)), "unexpected file progress")
        require(duplicates == (expected_matches if repeated else 0), "unexpected matches")
        matches += duplicates
        require(ready == int(p == end), "premature or missing ACK")
        body = b""
        if ready:
            acks += 1
            if end == total:
                body = read(rx, 32)
                require(body == digest, "bad final ACK")
                final_acks += 1
        if loss:
            write(tx, b"\0")
            lane, retry = 1, payload
        else:
            write(tx, b"\1" + p.to_bytes(4, "big") + body)
            first, retry = end, None
    require(lane == 1 and matches == expected_matches, "loss scenario not exercised")
    batches = (total+BATCH-1)//BATCH
    lost = int(fault == "final")
    require((acks, final_acks) == (batches+lost, 1+lost), "ACK count")
    require(observed.digest() == digest, "sender input digest")
    return dict(total=total, fault=fault, first=cut, frontier_at_loss=cut+overlap,
                matched_chunks=matches, matched_bytes=overlap, emitted_acks=acks,
                lost_acks=lost, delivered_acks=acks-lost, digest_acks=final_acks,
                sha256=digest.hex())


def trial(go, sender, fault, size=SHORT, seed=SEED):
    require(sender in ("go", "python") and fault in ("prefix7", "final"), "scenario")
    require(size in (SHORT, LARGE) and len(seed) == 16, "input parameters")
    receiver = "python" if sender == "go" else "go"
    with tempfile.TemporaryDirectory() as tmp, deadline():
        path = Path(tmp)/"received"
        require(shutil.disk_usage(tmp).free > size+128*1024**2, "insufficient scratch space")
        with ExitStack() as children:
            tx = children.enter_context(worker([*command(sender, go), "send", str(size), seed.hex()], tmp))
            rx = children.enter_context(worker([*command(receiver, go), "receive", path], tmp))
            report = relay(tx, rx, size, fault)
        with path.open("rb") as file:
            require(os.fstat(file.fileno()).st_size == size, "post-close length")
            actual = file_digest(file, "sha256").hexdigest()
        require(actual == report["sha256"], "post-close digest")
        return dict(sender=sender, receiver=receiver, seed=seed.hex(), post_close_sha256=actual, **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sender", required=True, choices=["go", "python"])
    parser.add_argument("--fault", required=True, choices=["prefix7", "final"])
    parser.add_argument("--large", action="store_true")
    parser.add_argument("--seed", default=SEED.hex())
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{32}", args.seed):
        parser.error("--seed must have 32 lowercase hex digits")
    with tempfile.TemporaryDirectory() as tmp:
        go = build(Path(tmp))
        result = trial(go, args.sender, args.fault, LARGE if args.large else SHORT, bytes.fromhex(args.seed))
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
