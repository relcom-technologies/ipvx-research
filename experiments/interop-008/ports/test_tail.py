"""STREAM-008 two-chunk final replay, at the receiver's adjacent Ethernet link."""
from hashlib import sha256, shake_256
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from exercise import bounded, worker
from fixture import BATCH, CHUNK, FILES, config, fixtures
from peer import ACK, DATA, Direction
from support import PortTest


FIRST = 4 * BATCH
SIZE = FIRST + 2 * CHUNK
BODY = shake_256(b"IPvX STREAM-008 two-chunk test").digest(SIZE)
DIGEST = sha256(BODY).digest()
LIMIT = 5_001 + 7_000_000


class LastHop:
    def __init__(self, path, keys):
        node, neighbour = path["nodes"][-1], path["nodes"][-2]
        self.data = Direction(neighbour, node, DATA, 6, path["context"],
                              path["forward"][-1], AESGCM(keys["data"]))
        self.ack = Direction(node, neighbour, ACK, 0, path["context"],
                             path["reverse"][-1], AESGCM(keys["ack"]))

    def seal(self, position, change=False):
        chunk = BODY[position:position+CHUNK]
        if change:
            chunk = chunk[:-1] + bytes([chunk[-1] ^ 1])
        raw = self.data.seal(SIZE, position//BATCH*BATCH, position, chunk)
        self.data.record(raw)
        return raw.hex()

    def read(self, answer):
        raw = bytes.fromhex(answer["ack"])
        record = self.ack.unseal(SIZE, raw)
        self.ack.record(raw)
        return record


class FinalTail(PortTest):
    def test_sizes_are_opt_in(self):
        for source in FILES:
            paths, keys = fixtures(source, os.urandom(16))
            for sending, new, size in ((False, False, SIZE), (True, False, SIZE),
                                       (False, True, SIZE-1), (False, True, SIZE+1)):
                init = config(source, sending, paths, keys)
                init["total"] = size
                with self.subTest(source=source, mode=(sending, new), size=size), \
                        TemporaryDirectory() as work, bounded():
                    with self.assertRaisesRegex(ValueError, "unable to initialize"):
                        with worker(self.tools[0], work, source, sending, init, receive7=new):
                            self.fail("unexpected receiver length")
                    self.assertFalse((Path(work)/"received").exists())

    def exercise(self, source, until, action):
        paths, keys = fixtures(source, os.urandom(16))
        init = config(source, False, paths, keys)
        init.update(total=SIZE, sha256=DIGEST.hex())
        primary, alternate = [LastHop(p, k) for p, k in zip(paths, keys, strict=True)]
        cutoff = min(until, LIMIT)
        with TemporaryDirectory() as work, bounded(), worker(
                self.tools[0], work, source, False, init, receive7=True) as rx:
            for index, first in enumerate(range(0, SIZE, BATCH)):
                end = min(first+BATCH, SIZE)
                frames = [primary.seal(pos) for pos in range(first, end, CHUNK)]
                row = rx.request(op="data", lane=0, now=(index+1)*1000+1, frames=frames)
                self.assertEqual(primary.read(row), (first, end, DIGEST if end == SIZE else b""))
            self.assertEqual(rx.request(op="grant", lane=1, now=3_000_000, until=until),
                             {"granted": True})
            partial = rx.request(op="data", lane=1, now=cutoff-2, frames=[alternate.seal(FIRST)])
            self.assertEqual(partial, dict(p=FIRST+CHUNK, f=SIZE, matches=1, ack=""))
            if action == "silence":
                self.stop(rx, op="finish", now=cutoff)
            else:
                position = FIRST if action == "repeat" else FIRST + CHUNK
                frame = alternate.seal(position, change=action == "different")
                at = cutoff + {"equal": 0, "late": 1}.get(action, -1)
                message = dict(op="data", lane=1, now=at, frames=[frame])
                if action == "match":
                    row = rx.request(**message)
                    self.assertEqual((row["p"], row["f"], row["matches"]), (SIZE, SIZE, 1))
                    self.assertEqual(alternate.read(row), (FIRST, SIZE, DIGEST))
                    rx.finish(at)
                else:
                    self.stop(rx, **message)
            self.assertEqual((Path(work)/"received").read_bytes(), BODY)

    def test_partial_final_retry(self):
        for source in FILES:
            for until in (6_505_000, 7_500_000):
                for action in ("match", "equal", "late", "silence", "repeat", "different"):
                    with self.subTest(source=source, until=until, action=action):
                        self.exercise(source, until, action)
