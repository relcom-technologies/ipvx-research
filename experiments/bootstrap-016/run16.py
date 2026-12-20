"""Execute the predeclared local process stops. Nothing binds a socket."""
from contextlib import closing
import json
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history16 import history, reader, require
from rotation16 import make
from audit7 import provision
from query15 import pack_notice
from timesource13 import Sources
from steps16 import TRIALS
from run11 import write


class Client:
    """One disposable worker. Only public responses enter the transcript."""

    def __init__(self, path, config, initial):
        self.path, self.config = path, config
        self.boot(4000, dict(config, initial=initial))

    def boot(self, ms, config):
        self.start = ms
        self.p = subprocess.Popen([sys.executable, "-I", "-B", HERE/"worker16.py", self.path],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={})
        try:
            self.write(config)
        except BaseException:
            self.close()
            raise

    def write(self, obj):
        line = json.dumps(obj, separators=(",", ":")).encode()+b"\n"
        require(len(line) <= 16384, "driver record")
        self.p.stdin.write(line)
        self.p.stdin.flush()

    def call(self, ms, op, **args):
        self.write(dict(tick=ms-self.start, op=op, **args))
        p = self.p
        if not select.select([p.stdout], [], [], 15)[0]:
            raise TimeoutError("worker wait")
        line = p.stdout.readline(65537)
        require(len(line) <= 65536 and line.endswith(b"\n"), "worker record")
        reply = json.loads(line)
        require(reply.keys() == {"value", "check"}, "reply shape")
        return reply["value"], reply["check"]

    def restart(self, ms):
        p = self.p
        require(p.poll() is None, "lost worker before requested stop")
        p.kill()
        require(p.wait(timeout=10) == -signal.SIGKILL, "unexpected exit status")
        p.stdin.close()
        with p.stdout:
            require(not p.stdout.read(1), "pending output")
        self.boot(ms, self.config)
        return self.observe(ms)

    def observe(self, ms):
        value, check = self.call(ms, "check")
        require(value == check, "unstable observation")
        return check

    def close(self):
        p = self.p
        try:
            p.stdin.close()
            require(p.wait(timeout=10) == 0, "abnormal final shutdown")
            require(not p.stdout.read(1), "extra output")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            p.stdout.close()


def play(client, steps, clocks, relay, heads, frames, query):
    pending, last = {}, {}
    first = None
    target, installed = 2, 2
    for ms, op in steps:
        extra = {}
        if op == "restart":
            check = client.restart(ms)
            value = "REOPENED"
        elif op.startswith("notice"):
            target = int(op[-1])
            raw = pack_notice(relay, frames[target, relay]).hex()
            extra.update(frame=raw)
            value, check = client.call(ms, "notice", frame=raw)
        elif op.startswith("clock"):
            height = int(op[-1])
            q, _ = client.call(ms, "begin")
            block = heads[height].checkpoint.block_hash
            replies = [clocks.answer(n, bytes.fromhex(q), height, block, ms, ms+10).hex()
                       for n in range(1, 5)]
            extra.update(challenge=q, replies=replies)
            value, check = client.call(ms, "finish", replies=replies)
        elif op == "retired":
            check = client.observe(ms)
            require(target == 4 and first is not None, "missing first request")
            # The old request still names its original H3. Test the changed
            # signing key in isolation before any duplicate suppression.
            prefix = bytes([relay])+heads[4].nodes[relay].signing_key+heads[3].checkpoint.block_hash
            reader(query, prefix+first, None)
            value = "REJECT"
            extra.update(request=first.hex())
        elif op in ("send", "drop"):
            value, check = client.call(ms, "send")
            if value != "NO_RESERVATION":
                h = installed+1
                raw = bytes.fromhex(value)
                require(len(raw) == 115 and h <= target and h not in pending, "outgoing request")
                key = heads[target].nodes[relay].signing_key
                prefix = bytes([relay])+key+heads[h].checkpoint.block_hash
                reader(query, prefix+raw, raw[18:19])
                require(raw[18] > last.get(h, 0), "provider duplicate")
                last[h] = raw[18]
                if first is None:
                    first = raw
                answer = frames[h, relay].hex()
                extra.update(request=value, response=answer)
                if op == "send":
                    pending[h] = answer
                value = "HELD" if op == "send" else "DROPPED"
        elif op.startswith("install"):
            h = int(op[-1])
            frame = pending.pop(h)
            value, check = client.call(ms, "install", frame=frame)
            require(value in ("HISTORY", "INSTALLED"), "unexpected installation result")
            installed = h
            extra.update(frame=frame)
        else:
            require(op in ("data", "reserve"), "unknown step")
            value, check = client.call(ms, op)
        yield dict(ms=ms, op=op, result=value, check=check, **extra)
    require(not pending, "unresolved delivery")


def run(root, fourth, query):
    root.mkdir()
    keys = set()

    def material(pair):
        return [k.private_bytes_raw().hex() for k in pair]

    for source in (1, 2):
        relay = source+2
        public, actors, new = make(source)
        with Sources(provision.parse(bytes.fromhex(public["local"])).profile) as clocks:
            public.update(clocks=clocks.keys.hex())
            heads, frames, _ = history(public, source, fourth, keys)
            write(root/f"chain-{source}.json", public)
            config = dict(local=public["local"], relay=relay, clocks=public["clocks"],
                          pin=public["pin"], actors=[material(actors[n]) for n in range(1, 5)],
                          successor=material(new))
            initial = [frames[h, relay].hex() for h in (1, 2)]
            for mode, steps in TRIALS.items():
                events = []
                try:
                    with tempfile.TemporaryDirectory() as work:
                        db = Path(work)/"trial.sqlite"
                        with closing(Client(db, config, initial)) as client:
                            events.extend(play(client, steps, clocks, relay, heads, frames, query))
                except BaseException:
                    write(root/f"incomplete-{source}-{mode}.json", events)
                    raise
                write(root/f"{source}-{mode}.json", events)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: run16.py NEW_DIRECTORY ABS_FOURTH_READER ABS_QUERY_READER")
    run(*map(Path, sys.argv[1:]))
