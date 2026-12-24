"""STREAM-014 Python file ports with a simulated adjacent hop and local pipes."""
from contextlib import chdir, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

PORTS = Path(__file__).resolve().parents[1] / "interop-008" / "ports"
sys.path.insert(0, str(PORTS))
import peer
from exercise import Worker, bounded
from fixture import BATCH, CHUNK, config, fixtures


BODY = bytes(range(256)) * 170  # 43,520 bytes. The last batch has two chunks.
DIGEST = sha256(BODY).digest()
CLI = [sys.executable, "-I", "-B", PORTS / "peer.py"]


def setup(sending, body=BODY, *, reverse=False):
    source = "python" if sending else "go"
    init = config(source, sending, *fixtures(source, bytes(range(16))))
    init.pop("seed", None)
    init.update(total=len(body), sha256=sha256(body).hexdigest())
    if reverse:
        init["lanes"].reverse()
    return init


def prepare(root, body=BODY):
    path = root / "input"
    path.touch(mode=0o600)
    path.write_bytes(body)
    return path


def seal(direction, total, first, position, data):
    raw = direction.seal(total, first, position, data)
    direction.record(raw)
    return raw.hex()


@contextmanager
def worker(root, mode):
    with bounded(), subprocess.Popen([*CLI, mode], cwd=root, env={},
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            yield Worker(process)
        finally:
            if process.poll() is None:
                process.kill()


class FilePorts(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def rejected(self, mode, init):
        result = subprocess.run([*CLI, mode], cwd=self.root, env={}, capture_output=True,
                                input=json.dumps(init).encode()+b"\n", timeout=5)
        self.assertEqual((result.returncode, result.stdout), (1, b'{"error":"STOP"}\n'))
        self.assertFalse((self.root / "received").exists())

    def stopped(self, worker):
        self.assertEqual(worker.read(), {"error": "STOP"})
        self.assertEqual(worker.process.wait(timeout=5), 1)
        self.assertEqual(worker.process.stdout.read(), b"")

    def test_sender_bytes_and_digest(self):
        for body, reverse in ((b"\x00", False), (BODY, True), (BODY[:BATCH+1], False)):
            with self.subTest(length=len(body)), worker(self.root, "file-send") as tx:
                prepare(self.root, body)
                init = setup(True, body, reverse=reverse)
                total = len(body)
                lane = init["lanes"][0]
                port = peer.Port(lane, lane["peer"], True, total)
                self.assertEqual(tx.request(**init), {"ready": True})
                tx.write(op="start")
                for first in range(0, total, BATCH):
                    row = tx.read()
                    end = min(first+BATCH, total)
                    self.assertEqual((row["op"], row["lane"], row["first"]), ("batch", 0, first))
                    wait = 5_000_000 if end == total else 1_000_000
                    self.assertEqual(row["deadline"], row["at"] + wait)
                    for pos, frame in zip(range(first, end, CHUNK), row["frames"], strict=True):
                        raw = bytes.fromhex(frame)
                        self.assertEqual(port.tx.unseal(total, raw), (first, pos, body[pos:pos+CHUNK]))
                        port.tx.record(raw)
                    digest = sha256(body).digest() if end == total else b""
                    answer = tx.request(op="ack", lane=0, frame=seal(port.rx, total, first, end, digest))
                    self.assertEqual(answer, dict(op="accepted", at=answer["at"], end=end, digest=digest.hex()))
                self.assertEqual(tx.read(), {"done": True})
                tx.exited()

    def test_receiver_two_chunk_tail(self):
        init = setup(False, reverse=True)
        total = len(BODY)
        tail = total-2*CHUNK
        with worker(self.root, "file-receive") as rx:
            self.assertEqual(rx.request(**init), {"ready": True})
            rx.write(op="start")
            for lane, config_row in enumerate(init["lanes"]):
                port = peer.Port(config_row, config_row["peer"], False, total)
                for pos in range(tail if lane else 0, total, CHUNK):
                    first = pos//BATCH * BATCH
                    frame = seal(port.rx, total, first, pos, BODY[pos:pos+CHUNK])
                    row = rx.request(op="data", lane=lane, frames=[frame])
                    self.assertEqual((row["p"], row["matches"]), (pos+CHUNK, lane))
                    end = min(first+BATCH, total)
                    if pos+CHUNK < end:
                        self.assertEqual(row["ack"], "")
                    else:
                        ack = bytes.fromhex(row["ack"])
                        self.assertEqual(port.tx.unseal(total, ack),
                                         (first, end, DIGEST if end == total else b""))
                        port.tx.record(ack)
                if lane == 0:
                    event = rx.read()
                    self.assertEqual(event, dict(op="sealed", at=event["at"], limit=event["at"]+7_000_000))
            self.assertEqual(rx.read()["reason"], "retry")
            self.assertEqual(rx.read(), {"done": True})
            rx.exited()
        received = self.root / "received"
        self.assertEqual(received.stat().st_mode & 0o077, 0)
        self.assertEqual(received.read_bytes(), BODY)

    def test_init_and_legacy_separation(self):
        prepare(self.root)
        for sending, mode in ((True, "file-send"), (False, "file-receive")):
            init = setup(sending)
            for change in (dict(total=0), dict(total=True), dict(total=float(len(BODY))),
                           dict(total=1_000_000_001), dict(sha256=DIGEST.hex().upper()),
                           dict(sha256="00"), dict(source=3-init["source"]),
                           dict(seed="00"*16), dict(path="input")):
                with self.subTest(mode=mode, change=change):
                    self.rejected(mode, dict(init, **change))
            for bad_peer in (42, 23, 22.0):
                changed = setup(sending)
                changed["lanes"][0]["peer"] = bad_peer
                with self.subTest(mode=mode, peer=bad_peer):
                    self.rejected(mode, changed)
        for mode, sending in (("auto", True), ("auto7", False)):
            source = "python" if sending else "go"
            legacy = config(source, sending, *fixtures(source, bytes(range(16))))
            legacy["lanes"].reverse()
            self.rejected(mode, legacy)

    def test_private_regular_input_before_ready(self):
        init = setup(True)
        self.rejected("file-send", init)
        path = prepare(self.root)
        for change in (dict(total=len(BODY)-1), dict(total=len(BODY)+1), dict(sha256="00"*32)):
            self.rejected("file-send", dict(init, **change))
        self.root.chmod(0o750)
        self.rejected("file-send", init)
        self.rejected("file-receive", setup(False))
        self.root.chmod(0o700)
        path.chmod(0o640)
        self.rejected("file-send", init)
        path.chmod(0o600)
        path.rename(self.root / "ordinary")
        path.symlink_to("ordinary")
        self.rejected("file-send", init)
        path.unlink()
        os.mkfifo(path, 0o600)
        self.rejected("file-send", init)
        path.unlink()
        path.mkdir(mode=0o700)
        self.rejected("file-send", init)

    def test_recheck_after_ready(self):
        for change in ("bytes", "length", "replacement", "permissions"):
            path = prepare(self.root)
            with self.subTest(change=change), worker(self.root, "file-send") as tx:
                self.assertEqual(tx.request(**setup(True)), {"ready": True})
                if change == "replacement":
                    path.rename(self.root / "original")
                    prepare(self.root)
                elif change == "permissions":
                    path.chmod(0o640)
                elif change == "length":
                    path.write_bytes(BODY+b"x")
                else:
                    path.write_bytes(b"x"+BODY[1:])
                tx.write(op="start")
                self.stopped(tx)

    def test_mutation_after_first_batch_and_on_retry(self):
        for retry in (False, True):
            path = prepare(self.root)
            with self.subTest(retry=retry), worker(self.root, "file-send") as tx:
                init = setup(True)
                self.assertEqual(tx.request(**init), {"ready": True})
                self.assertEqual(tx.request(op="start")["first"], 0)
                with path.open("r+b") as stream:
                    stream.seek(0 if retry else BATCH)
                    stream.write(b"x")
                if not retry:
                    port = peer.Port(init["lanes"][0], 22, True, len(BODY))
                    ack = seal(port.rx, len(BODY), 0, BATCH, b"")
                    self.assertEqual(tx.request(op="ack", lane=0, frame=ack)["end"], BATCH)
                # With no ACK the sender must verify the first batch again on lane 1.
                self.stopped(tx)

    def test_time_spent_reading_and_serializing_counts(self):
        path = prepare(self.root)
        with chdir(self.root), path.open("rb") as file:
            for stage in ("read", "serialize"):
                for grant, check in ((500_000, 500_000), (4_000_000, 1_000_010), (4_000_000, 9)):
                    with self.subTest(stage=stage, grant=grant, check=check):
                        sender = peer.Sender(None, DIGEST, fd=file.fileno(), total=len(BODY))
                        port = peer.Port(setup(True)["lanes"][0], 22, True, len(BODY))
                        port.until = grant
                        clock = Mock()
                        clock.now.side_effect = [10, check] if stage == "read" else [10, 10, check]
                        with patch.object(peer, "print", create=True) as output, self.assertRaises(ValueError):
                            peer.auto_send(sender, [port], clock)
                        output.assert_not_called()
                        self.assertEqual((port.tx.frames, sender.waiting, sender.deadline), (0, False, None))
                        self.assertEqual(port.tx.digest.digest(), sha256().digest())
