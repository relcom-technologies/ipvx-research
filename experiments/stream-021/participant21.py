"""One local BCP authority and, when selected, one attached stream process."""
from contextlib import ExitStack, closing
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), *(str(HERE.parent/p) for p in
                ("route-005", "stream-002", "stream-020", "stream-007"))]
from worker import (Journal, PEER_LINKS, PEERS, Speaker, canonical, check, clock, drop, elapsed,
                    mac, public_keys, timers)
from topology import encrypt, path, sign
from drive import cleanup, write
from layout import assigned, configuration
from objects import SEED
from open21 import Opening
from refresh21 import FIRST, STEP, TTL, Refresh

DOMAIN = b"IPvX/STREAM-021/report\0"
DIGEST = {706561: "92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a",
          1000000000: "1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f"}


class Participant(Opening, Refresh, Speaker):
    schema = "STREAM-021/node/1"
    domain = DOMAIN

    def __init__(self, n, ports, fds, args, journal, stack):
        self.source, self.total = args["source"], args["total"]
        self.checksum = bytes.fromhex(DIGEST[self.total])
        check(set(args) == {"source", "total", "origin"} | ({"mode"} if n == 7 else set())
              and self.source in (1, 2), "startup fields")
        self.paths = [path(i, 0, self.source) for i in (3, 23)]
        self.opened, self.manifests = {}, {}
        self.mode = args.get("mode")
        roster = [public_keys(sign(i), encrypt(i)) for i in PEERS]
        super().__init__(n, (sign(n), encrypt(n)), ports,
                         dict(origin=args["origin"], roster=roster, quiet=False), journal)
        # Speaker.export consults this ROUTE-005 test flag during discovery.
        self.log = dict(schema=self.schema, node=n, source=self.source, quiet=False,
                        total=self.total, checkpoint=self.point.encode().hex(), events=[])
        self.stack, self.fds = stack, fds
        self.proc = None
        self.finished = self.killed = self.ready = False
        self.granted = {}
        self.pair = set()
        self.init_refresh()

    def event(self, at, *items):
        log = self.log["events"]
        check(0 <= at < 178_000_000 and len(log) < 4096 and
              (not log or log[-1][0] <= at), "event clock")
        log.append([at, *items])

    def tx(self, peer, frame):
        # Speaker.rx has authenticated and rewrapped the opening. The
        # transit role sees only the immutable request context and envelope.
        if self.n > 2 and frame.kind in (5, 6):
            f = frame.fields
            lane, = [i for i, nodes in enumerate(self.paths) if self.n in nodes]
            nodes = self.paths[lane]
            check(f["path"] == (nodes if frame.kind == 5 else nodes[::-1]), "transit path")
            if frame.kind == 5:
                check(not self.opened, "duplicate opening")
                self.opened[lane] = f["immutable_hash"]
                self.request = f["message"], f["request_hash"]
            else:
                check(lane in self.opened and self.request == (f["message"], f["request_hash"]),
                      "transit receipt binding")
        super().tx(peer, frame)
        if self.n > 2 and frame.kind == 6:
            self.launch()

    def launch(self):
        check(self.proc is None and len(self.fds) == 2, "bulk role")
        lanes = []
        for i, nodes in enumerate(self.paths):
            lane = dict(nodes=nodes)
            if self.n in nodes:
                # The link helper reads only sessions incident to this node.
                ids = [self.sessions[b] if a == self.n else self.sessions[a]
                       if b == self.n else None for a, b in zip(nodes, nodes[1:])]
                lane.update(context=self.opened[i], sessions=ids)
                if self.n <= 2:
                    manifest = self.manifests[i]
                    lane.update(data=manifest.data, ack=manifest.ack)
            lanes.append(lane)
        cfg, fds = configuration(self.n, self.source, lanes, self.fds, self.total,
                                 self.checksum, self.origin)
        cfg["Profile"] = "STREAM-020"
        if self.n > 2:
            del cfg["Hash"]
        if self.n == self.source:
            cfg["Seed"] = SEED.hex()
        if self.n == 7:
            cfg["Fault"] = self.mode
        cmd = ([sys.executable, "-I", "-B", str(HERE/"peer21.py")]
               if self.n == 2 else ["/opt/stream/worker"])
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     pass_fds=fds, env={"GOMAXPROCS": "1", "GOMEMLIMIT": "32MiB"})
        self.stack.callback(cleanup, self.proc)
        for fd in fds:
            os.close(fd)
        self.event(self.us(), "launch", self.proc.pid)
        write(self.proc, cfg)

    def offer(self, k, lane):
        # Let both endpoint lanes start together in primary/alternate order.
        # Subsequent offers are independent, including after a broken path.
        first = 3 if self.n == self.source else 0
        if self.finished or k < first:
            return
        check(self.ready and not self.killed and lane in self.opened, "grant before worker")
        if self.n <= 2 and k == first:
            check(lane not in self.pair, "duplicate initial offer")
            self.pair.add(lane)
            if len(self.pair) != 2:
                return
            for index in (0, 1):
                self.issue(k, index)
        else:
            self.issue(k, lane)

    def issue(self, k, lane):
        now = self.us()
        origin = FIRST+k*STEP
        until = origin+TTL
        prev = self.granted.get(lane)
        check(origin <= now < origin+1_000_000 and until <= 190_000_000 and
              (prev is None or now < prev < until), "stale renewal")
        write(self.proc, dict(ID=lane, Until=until))
        self.event(now, "grant", k, lane, until)
        self.granted[lane] = until

    def status(self):
        p = self.proc
        line = p.stdout.readline(32)
        if not self.ready:
            check(line == b"READY\n", "bulk startup")
            self.ready = True
            self.event(self.us(), "ready")
            return
        if self.n == 7 and self.mode != "control":
            check(line == b"held\n", "expected hold")
            p.kill()
            check(p.wait(timeout=2) == -signal.SIGKILL, "unexpected relay exit")
            self.killed = True
            self.event(self.us(), "killed")
        else:
            status = "sent" if self.n == self.source else "received"
            check(self.n in (1, 2) and line == (status+"\n").encode() and
                  p.wait(timeout=2) == 0, "unexpected bulk exit")
            self.event(self.us(), status)
            print(status, flush=True)
        self.finished = True

    def rx(self, peer):
        if self.us() < FIRST:
            return super().rx(peer)
        raw, addr = self.ports[peer].recvfrom(1515)
        at = self.us()
        check(addr[0] == f"r{self.n}p{peer}" and addr[1] == 0x88b5 and
              addr[2] == 0 and raw[6:12] == mac(peer), "refresh ingress")
        self.event(at, "rx", peer, sha256(raw).hexdigest())
        got = self.core.receive(raw, **elapsed(at))
        check(got.action == "CACHE_ROUTE" and got.frame.kind == 4, "expected route")
        self.refresh(got.frame, at)

    def run(self):
        jobs = [(t, action, arg) for t, action, arg in timers(self.n) if action == "hello"]
        if self.n <= 2:
            jobs.append((4_000_000, "discovery", 0))
            if self.n == self.source:
                jobs.append((5_100_000, "open", 0))
            jobs.extend((FIRST+k*STEP, "refresh", k) for k in range(114))
        by_fd = {s.fileno(): peer for peer, s in self.ports.items()}
        while (now := self.us()) < 175_000_000:
            if jobs and now >= jobs[0][0]:
                due, action, arg = jobs.pop(0)
                check(now-due < 250_000, "missed timer")
                if action == "hello":
                    self.hello(arg)
                elif action == "discovery":
                    self.export()
                elif action == "open":
                    self.begin()
                else:
                    self.announce(arg)
                continue
            watch = [0, *by_fd]
            if self.proc and not self.finished:
                watch.append(self.proc.stdout.fileno())
            due = jobs[0][0] if jobs else 175_000_000
            ready = select.select(watch, [], [], (due-now)/1e6)[0]
            for fd in ready:
                if fd == 0:
                    check(os.read(0, 32) == b"STOP\n" and not os.read(0, 1), "unexpected command")
                    return self.stop()
                if fd in by_fd:
                    self.rx(by_fd[fd])
                else:
                    self.status()
        raise TimeoutError("local participant deadline")

    def stop(self):
        self.event(self.us(), "stop")
        check(set(self.ports) == set(self.sessions) and bool(self.fds) == bool(self.proc),
              "incomplete startup")
        if self.proc and not self.finished:
            check(self.n > 2 and not self.killed and self.ready, "unfinished endpoint")
            write(self.proc, dict(ID=-1))
            check(self.proc.wait(timeout=2) == 0 and self.proc.stdout.readline(32) == b"stopped\n",
                  "relay shutdown")
            self.event(self.us(), "stopped")

    def save(self):
        check(self.log.pop("quiet") is False, "discovery omission")
        self.log["signature"] = self.sign.sign(self.domain+canonical(self.log)).hex()
        with Path(f"/tmp/bcp-{self.n}.json").open("xb") as file:
            file.write(canonical(self.log)+b"\n")


def main(participant=Participant):
    drop()
    n = int(sys.argv[1])
    check(n in PEERS, "node")
    with ExitStack() as stack:
        ports = {}
        fds = list(map(int, sys.argv[2:]))
        count = len(PEER_LINKS[n])
        for peer, fd in zip(PEER_LINKS[n], fds[:count], strict=True):
            s = stack.enter_context(socket.socket(fileno=fd))
            check(s.family == socket.AF_PACKET and s.type == socket.SOCK_RAW and
                  s.getsockname()[:2] == (f"r{n}p{peer}", 0x88b5), "control socket")
            s.setblocking(False)
            ports[peer] = s
        print("BOUND", flush=True)
        data = sys.stdin.buffer.readline(4096)
        check(data.endswith(b"\n"), "configuration")
        args = json.loads(data)
        pairs = [p for p in assigned(args["source"]) if p[0] == n]
        bulk = dict(zip(pairs, fds[count:], strict=True))
        actor = participant(n, ports, bulk, args, stack.enter_context(closing(Journal())), stack)
        check(actor.us() < 0, "late startup")
        # A failed peer can end a trial early. Retain the partial journal.
        def terminate(*_):
            raise SystemExit(2)
        signal.signal(signal.SIGTERM, terminate)
        print("READY", flush=True)
        try:
            actor.run()
        finally:
            if "signature" not in actor.log:
                actor.save()


if __name__ == "__main__":
    main()
