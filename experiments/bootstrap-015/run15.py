"""Local withdrawal with no knowledge of the worker's cache at the provider."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from query15 import Source, require
from run14 import Issuer, Link, devices, pack_delta, read_exact, wait_until, write

MODES = ("full", "cached", "pull", "request-loss", "reply-loss", "silent")


class Duplex(Link):
    def __init__(self):
        self.fd, writer = os.pipe()
        try:
            self.p = subprocess.Popen([sys.executable, "-I", "-B", HERE/"worker15.py", str(writer)],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      pass_fds=(writer,), env={})
        except BaseException:
            os.close(self.fd)
            raise
        finally:
            os.close(writer)
        self.dispatch = []
        self.service = []

    def close(self):
        try:
            super().close()
        finally:
            os.close(self.fd)

    def finish(self):
        fd = self.p.stdout.fileno()
        deadline = time.monotonic()+12
        size = int.from_bytes(read_exact(fd, 4, deadline), "big")
        require(0 < size <= 512*1024, "path report size")
        result = json.loads(read_exact(fd, size, deadline))
        require(self.p.wait(timeout=10) == 0 and not self.p.stdout.read(1), "worker exit")
        require(result.keys() == {"path", "controls", "queries", "samples"}, "path fields")
        return dict(result, dispatch=self.dispatch, service=self.service)


def process(link, mode, provider, raw, origin):
    """Model loss outside the source. Never synthesize a request or schedule an answer."""
    received = time.monotonic_ns()-origin
    require(len(raw) == 115 and len(link.service) < 3, "unexpected return traffic")
    reply = None
    if mode == "request-loss" and not link.service:
        result = "REQUEST_LOST"
    elif mode == "silent":
        result = "OFFLINE"
    else:
        reply = provider.answer(raw)
        require(reply is not None, "provider rejected query")
        result = "REPLY_LOST" if mode == "reply-loss" and not link.service else "DELIVER"
    entry = dict(frame=raw.hex(), observed_ns=received, result=result,
                 response=reply.hex() if reply else None, decided_ns=time.monotonic_ns()-origin)
    if result == "DELIVER":
        link.control(reply, origin)
    link.service.append(entry)


def exchange(links, providers, delta, full, origin):
    for mode, link in links.items():
        link.control(full if mode == "full" else delta, origin)
    channels = {link.fd: mode for mode, link in links.items()}
    deadline = time.monotonic()+10
    while channels:
        remaining = deadline-time.monotonic()
        require(remaining > 0, "exchange timeout")
        for fd in select.select(list(channels), [], [], remaining)[0]:
            frame = os.read(fd, 115)
            if frame:
                mode = channels[fd]
                process(links[mode], mode, providers[mode], frame, origin)
            else:
                del channels[fd]


def deployment(root, source, home, stack, binary):
    relay = source+2
    actors, _ = devices()
    issuer = Issuer(home, actors)
    first, second = issuer.issue(0, 0), issuer.issue(3, 0)
    config = dict(
        actors=[[k.private_bytes_raw().hex() for k in actors[n]] for n in range(1, 5)],
        source=source, relay=relay, local=issuer.local.hex(), second=second[relay].hex(),
        enrollment=issuer.enrollment.hex(), votes=issuer.first_votes.hex())
    links = {}
    for mode in MODES if source == 1 else reversed(MODES):
        link = links[mode] = Duplex()
        stack.callback(link.close)
        link.send(json.dumps(dict(config, retain=mode == "cached")).encode())
    del config
    for link in links.values():
        link.ready()
    origin = time.monotonic_ns()+250_000_000
    for link in links.values():
        link.send(origin.to_bytes(8, "big"))
    require(time.monotonic_ns() < origin, "missed origin")
    wait_until(origin+1_000_000_000)
    requested = time.monotonic_ns()
    third = issuer.issue(4, source)
    certified = time.monotonic_ns()

    # Each control channel has its own reply budget, even when two lab
    # alternatives represent the same enrolled relay and certificate.
    full = third[relay]
    key = actors[relay][0].public_key().public_bytes_raw()
    providers = {mode: Source(binary, issuer.local, relay, key, full) for mode in links}
    exchange(links, providers, pack_delta(relay, full), full, origin)
    write(root/f"chain-{source}.json", dict(local=issuer.local.hex(),
          enrollment=issuer.enrollment.hex(),
          updates=[[u[r].hex() for r in (3, 4)] for u in (first, second, third)]))
    for mode, link in links.items():
        doc = link.finish()
        doc.update(request_ns=requested-origin, certified_ns=certified-origin)
        write(root/f"{source}-{mode}.json", doc)


def run(root, binary):
    require(root.is_absolute() and binary.is_absolute() and binary.is_file()
            and not binary.is_symlink(), "paths")
    root.mkdir(mode=0o700)
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home, ExitStack() as stack:
            deployment(root, source, Path(home), stack, binary)
        require(not Path(home).exists(), "temporary storage remains")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: run15.py NEW_ABSOLUTE_PUBLIC_DIRECTORY ABS_GO_QUERY_READER")
    run(Path(sys.argv[1]), Path(sys.argv[2]))
    print("Both local withdrawals finished. Verify the public directory before use.")
