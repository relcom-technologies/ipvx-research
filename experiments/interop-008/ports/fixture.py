"""Public test fixtures for the framed port experiment. No production key material."""
from hashlib import sha256, shake_256
import struct


TOTAL, CHUNK, BATCH = 40961, 1280, 10240
GRANT = 4_000_000
ROUTES = ((1, 3, 4, 7, 13, 19, 22, 2), (1, 23, 24, 27, 33, 39, 42, 2))
FILES = {
    "python": ("000102030405060708090a0b0c0d0e0f",
               "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e"),
    "go": ("0f0e0d0c0b0a09080706050403020100",
           "0c3eaa5ffd3db8a94de2a93b3823d5ee5b5a311fdfad8b223a8bd56fbe208b99"),
}
CASES = [(source, fault) for source in FILES for fault in ("prefix7", "final")]
PCAP = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 1514, 1)
PACKET = struct.Struct("<IIII")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def payload(source):
    seed, digest = FILES[source]
    raw = b"".join(shake_256(bytes.fromhex(seed) + first.to_bytes(4, "big")).digest(
        min(BATCH, TOTAL-first)) for first in range(0, TOTAL, BATCH))
    require(sha256(raw).hexdigest() == digest, "planned input digest")
    return raw


def fixtures(source, label):
    # All fields are reproducible from a public run label. Never use these
    # vectors for a real deployment or any non-public application data.
    require(source in FILES and type(label) is bytes and len(label) == 16, "test inputs")
    paths, ends = [], []
    for lane, chain in enumerate(ROUTES):
        def sample(role):
            return sha256(b"IPvX INTEROP-008 ports\0" + label + bytes([lane, role])).digest()
        paths.append(dict(nodes=list(chain if source == "go" else reversed(chain)),
                          context=sample(0), until=GRANT,
                          forward=[sample(i) for i in range(1, 8)],
                          reverse=[sample(i) for i in range(8, 15)]))
        ends.append(dict(data=sample(15), ack=sample(16)))
    return paths, ends


def config(source, sending, paths, ends):
    seed, digest = FILES[source]
    lanes = []
    for path, end in zip(paths, ends, strict=True):
        tx, rx = path["forward"], path["reverse"]
        lanes.append(dict(peer=path["nodes"][1 if sending else -2],
                          send=(tx[0] if sending else rx[-1]).hex(),
                          read=(rx[0] if sending else tx[-1]).hex(),
                          context=path["context"].hex(), until=path["until"],
                          data=end["data"].hex(), ack=end["ack"].hex()))
    return dict(op="init", total=TOTAL, sha256=digest, lanes=lanes,
                source=1 if source == "go" else 2, **(dict(seed=seed) if sending else {}))
