"""One local Python endpoint. The receiver gets only the opening and plaintext records."""
from hashlib import sha256, shake_256
import os
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "stream-003"))
from endpoint import BATCH, CHUNK, OpaqueReceiver, require


def read(length):
    raw = sys.stdin.buffer.read(length)
    require(len(raw) == length)
    return raw


def write(raw):
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def send(total, seed):
    require(0 < total <= 10**9 and len(seed) == 16)

    def chunk_group(first):
        return shake_256(seed + first.to_bytes(4, "big")).digest(min(BATCH, total-first))

    digest = sha256()
    for first in range(0, total, BATCH):
        digest.update(chunk_group(first))
    write(struct.pack(">I32s", total, digest.digest()))
    lane = 0
    for first in range(0, total, BATCH):
        data = chunk_group(first)
        end = first + len(data)
        while True:
            write(struct.pack(">BIH", lane, first, len(data)) + data)
            status = read(1)
            if status == b"\0":
                require(lane == 0)
                lane = 1
                continue
            require(status == b"\1" and read(4) == end.to_bytes(4, "big"))
            if end == total:
                require(read(32) == digest.digest())
            break


def receive(path):
    total, digest = struct.unpack(">I32s", read(36))
    require(0 < total <= 10**9)
    with open(path, "xb+", opener=lambda name, flags: os.open(name, flags, 0o600)) as file:
        rx = OpaqueReceiver(file, total, digest)
        while head := sys.stdin.buffer.read(7):
            lane, first, length = struct.unpack(">BIH", head)
            require(lane in (0, 1) and first < total and first % BATCH == 0)
            require(0 < length <= min(BATCH, total-first))
            data = read(length)
            previous = rx.duplicates
            for i in range(0, length, CHUNK):
                ack = rx.accept(lane, 0, first, first+i, data[i:i+CHUNK])
            # An incomplete batch emits telemetry only, never an ACK.
            write(struct.pack(">BIIB", ack is not None, rx.position, rx.frontier,
                              rx.duplicates-previous) + (ack or b""))
        require(rx.verified and rx.position == total)


if __name__ == "__main__":
    if sys.argv[1] == "send":
        send(int(sys.argv[2]), bytes.fromhex(sys.argv[3]))
    else:
        require(sys.argv[1] == "receive")
        receive(sys.argv[2])
