"""STREAM-017 synchronous commands with real private files and logical clocks."""
from contextlib import chdir, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-014"))
from test_file import BODY, CHUNK, PORTS, peer, prepare, seal, setup


END = 8_000_000
READY, STOP, DONE = {"ready": True}, {"error": "STOP"}, {"done": True}
GRANTED = {"granted": True}
FINISH = dict(op="finish", now=END)


def init(sending, data=BODY):
    return dict(setup(sending, data, reverse=True), hard_until=END)


def extensions(lane):
    return [dict(op="grant", lane=lane, now=t, until=t+4_000_000) for t in (2_000_000, 4_000_000)]


def local_port(config, lane):
    row = config["lanes"][lane]
    return peer.Port(row, row["peer"], config["source"] == 2, config["total"])


class Window(unittest.TestCase):
    def commands(self, mode, *records, data=BODY, mutate_at=None):
        """Use in-memory CLI streams, including os.read for legacy automatic modes."""
        lines = BytesIO(b"".join(json.dumps(r).encode()+b"\n" for r in records))
        out = StringIO()
        with TemporaryDirectory() as work, chdir(work):
            path = prepare(Path(work), data)
            number = 0

            def read(size):
                nonlocal number
                if number == mutate_at:
                    path.write_bytes(bytes([data[0] ^ 1])+data[1:])
                number += 1
                return lines.readline(size)

            stdin = SimpleNamespace(buffer=SimpleNamespace(readline=read))
            with (patch.object(sys, "argv", ["peer.py", mode]), patch.object(sys, "stdin", stdin),
                  patch.object(sys, "path", sys.path.copy()), patch("os.read", lambda fd, n: read(n)),
                  redirect_stdout(out)):
                code = 0
                try:
                    runpy.run_path(str(PORTS/"peer.py"), run_name="__main__")
                except SystemExit as exc:
                    code = exc.code
            answers = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual(code, int(answers[-1] == STOP))
            file = Path("received")
            if file.exists():
                self.assertEqual(file.stat().st_mode & 0o077, 0)
                if answers[-1] == DONE:
                    self.assertEqual(file.read_bytes(), data)
            return answers

    def test_strict_init(self):
        for sending, mode in ((True, "window-send"), (False, "window-receive")):
            cfg = init(sending)
            for value in (0, -1, True, 8_000_000.0, "8000000", None, 190_000_001):
                with self.subTest(mode=mode, value=value):
                    self.assertEqual(self.commands(mode, dict(cfg, hard_until=value)), [STOP])
            self.assertEqual(self.commands(mode, setup(sending)), [STOP])
            self.assertEqual(self.commands(mode, dict(cfg, seed="00"*16)), [STOP])
            self.assertEqual(self.commands(mode, dict(cfg, source=3-cfg["source"])), [STOP])
            for lane in (0, 1):
                bad = dict(init(sending), hard_until=4_000_000)
                bad["lanes"][lane]["until"] += 1
                self.assertEqual(self.commands(mode, bad), [STOP])
            self.assertEqual(self.commands(mode, cfg, dict(op="start")), [READY, STOP])
        for mode in ("file-send", "file-receive", "renew-send", "auto7", "receive7"):
            cfg = dict(setup(mode.endswith("send")), hard_until=END)
            self.assertEqual(self.commands(mode, cfg), [STOP])

    def test_initial_ceiling_and_input(self):
        for ceiling in (1, 4_000_000, 190_000_000):
            cfg = dict(init(True), hard_until=ceiling)
            for lane in cfg["lanes"]:
                lane["until"] = min(4_000_000, ceiling)
            result = self.commands("window-send", cfg, dict(op="send", now=0))
            self.assertEqual((result[0], result[-1]), (READY, STOP))  # EOF without finish
            port = local_port(cfg, 0)
            self.assertEqual(result[1].keys(), {"lane", "frames"})
            self.assertEqual(len(result[1]["frames"]), 8)
            for pos, frame in enumerate(result[1]["frames"]):
                raw = bytes.fromhex(frame)
                i = pos*CHUNK
                self.assertEqual(port.tx.unseal(len(BODY), raw), (0, i, BODY[i:i+CHUNK]))
                port.tx.record(raw)
            self.assertEqual(self.commands("window-send", cfg, dict(op="send", now=ceiling)), [READY, STOP])

    def test_extensions(self):
        for sending, mode in ((True, "window-send"), (False, "window-receive")):
            for lane in (0, 1):
                old, new = extensions(lane)
                for bad in (dict(new, until=END+1), dict(new, hard_until=END+1),
                            dict(new, now=old["until"]), dict(new, now=1_999_999, until=6_000_001),
                            dict(new, now=2_000_000, until=6_500_001), dict(new, until=END/1.0)):
                    with self.subTest(mode=mode, lane=lane, bad=bad):
                        self.assertEqual(self.commands(mode, init(sending), old, bad), [READY, GRANTED, STOP])

    def test_sender_retry(self):
        data = b"file"
        cfg = init(True, data)
        port = local_port(cfg, 1)
        digest = sha256(data).digest()
        frame = seal(port.rx, len(data), 0, len(data), digest)
        commands = [cfg, dict(op="send", now=2_000_000), *extensions(1),
                    dict(op="timeout", now=7_000_000), dict(op="send", now=7_000_001)]
        for t in (END-1, END, END+1):
            ack = dict(op="ack", lane=1, now=t, frame=frame)
            result = self.commands("window-send", *commands, ack, FINISH, data=data)
            self.assertEqual(result[0], READY)
            self.assertEqual(result[1]["lane"], 0)
            self.assertEqual(result[2:5], [GRANTED, GRANTED, {"lane": 1}])
            self.assertEqual(result[5]["lane"], 1)
            expected = [dict(end=len(data), digest=digest.hex()), DONE] if t < END else [STOP]
            self.assertEqual(result[6:], expected)
        for changes in (dict(mutate_at=5), dict()):
            trial = commands.copy()
            if not changes:
                trial[-1] = dict(op="send", now=END)
            result = self.commands("window-send", *trial, data=data, **changes)
            self.assertEqual(result[4:], [{"lane": 1}, STOP])

    def test_receiver_retains_only_while_live(self):
        data = BODY[:2*CHUNK]
        cfg = init(False, data)
        batches = []
        for lane in (0, 1):
            rx = local_port(cfg, lane).rx
            frames = [seal(rx, len(data), 0, pos, data[pos:pos+CHUNK]) for pos in (0, CHUNK)]
            batches.append(dict(op="data", now=2_000_000, lane=lane, frames=frames))
        initial = [cfg, batches[0], *extensions(1)]
        for t in (END-1, END, END+1):
            out = self.commands("window-receive", *initial, dict(batches[1], now=t), FINISH, data=data)
            self.assertEqual(out[0], READY)
            self.assertTrue(out[1]["ack"])
            self.assertEqual(out[2:4], [GRANTED, GRANTED])
            if t < END:
                self.assertEqual(out[4]["matches"], 2)
                self.assertEqual(local_port(cfg, 1).tx.unseal(len(data), bytes.fromhex(out[4]["ack"])),
                                 (0, len(data), sha256(data).digest()))
                self.assertEqual(out[5:], [DONE])
            else:
                self.assertEqual(out[4:], [STOP])
        for t, expected in ((END-1, STOP), (END, DONE)):
            out = self.commands("window-receive", *initial, dict(FINISH, now=t), data=data)
            self.assertEqual(out[-1], expected)


if __name__ == "__main__":
    unittest.main()
