"""Linux-only experimental host for a C99 forwarding core. Inherited ports only."""
from base64 import b64encode
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import select
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from binding import Relay

LIB = Path("/opt/stream/relay.so")
PATHS = ((1, 3, 4, 7, 13, 19, 22, 2), (1, 23, 24, 27, 33, 39, 42, 2))


def need(ok):
    if not ok:
        raise ValueError("invalid private transit state")


def key(s):
    k = bytes.fromhex(s)
    need(len(k) == 32 and k.hex() == s and any(k))
    return k


class Count:
    def __init__(self):
        self.frames = self.size = 0
        self.digest = sha256()

    def add(self, data):
        self.frames += 1
        self.size += len(data)
        self.digest.update(len(data).to_bytes(2, "big"))
        self.digest.update(data)


class Port:
    def __init__(self, stack, row, node, peer):
        need(set(row) == {"Peer", "FD", "Read", "Send"} and type(row["Peer"]) is int and
             row["Peer"] == peer and type(row["FD"]) is int and row["FD"] >= 3)
        self.peer = peer
        self.interface = f"r{node}p{peer}"
        self.sock = stack.enter_context(socket.socket(fileno=row["FD"]))
        need(self.sock.family == socket.AF_PACKET and self.sock.type == socket.SOCK_RAW)
        need(self.sock.getsockname()[:2] == (self.interface, 0x88b6))
        self.sock.setblocking(False)
        self.rx, self.tx = Count(), Count()

    def report(self):
        return dict(peer=self.peer, tx=self.tx.frames, rx=self.rx.frames,
                    tx_bytes=self.tx.size, rx_bytes=self.rx.size,
                    tx_sha256=self.tx.digest.hexdigest(), rx_sha256=self.rx.digest.hexdigest())


def run(stack):
    config = sys.stdin.buffer.readline(4096)
    flags = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    need(int(flags["NoNewPrivs"]) == 1 and
         all(int(flags[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh")))
    need(config.endswith(b"\n"))
    c = json.loads(config)
    need(set(c) == {"Origin", "Total", "Node", "Source", "Hash", "Lanes"})
    node, src, total = c["Node"], c["Source"], c["Total"]
    need(all(type(c[k]) is int for k in ("Origin", "Total", "Node", "Source")))
    need(node in (4, 27) and src in (1, 2) and total in (40961, 1000000000))
    lane, = c["Lanes"]
    i = int(node == 27)
    nodes = PATHS[i][::1 if src == 1 else -1]
    ix = nodes.index(node)
    need(set(lane) == {"ID", "Nodes", "Context", "Ports"} and type(lane["ID"]) is int
         and lane["ID"] == i and tuple(lane["Nodes"]) == nodes)
    up, down = lane["Ports"]
    need(up["FD"] != down["FD"])
    keys = b"".join(key(k) for k in (up["Read"], down["Send"], down["Read"], up["Send"]))
    ports = [Port(stack, up, node, nodes[ix-1]), Port(stack, down, node, nodes[ix+1])]
    library = sha256(LIB.read_bytes()).hexdigest()
    relay = stack.enter_context(Relay(LIB, i, ix, total, nodes, key(lane["Context"]), keys))
    cut = total//20480*10240
    capture = {0, cut-10240, cut, (total-1)//10240*10240}
    samples, grants = [], []

    def now():
        us = time.monotonic_ns()//1000-c["Origin"]
        need(0 <= us < 195000000)
        return us

    # No control message is sent before READY. The controller writes
    # one small atomic JSON line per grant or stop.
    messages = stack.enter_context(os.fdopen(os.dup(0), "rb", buffering=0))
    print("READY", flush=True)
    sockets = [p.sock for p in ports]
    while True:
        ready = select.select([0]+sockets, [], [], 5)[0]
        if not ready:
            now()
            continue
        if 0 in ready:
            line = messages.readline(4096)
            need(line.endswith(b"\n"))
            msg = json.loads(line)
            need(type(msg["ID"]) is int)
            if msg == {"ID": -1}:
                need(grants and len(ready) == 1)
                break
            need(set(msg) == {"ID", "Until"} and msg["ID"] == i)
            when = now()
            relay.grant(when, msg["Until"])
            grants.append([when, msg["Until"], 0, 0, 0])
            need(len(grants) <= 128)
            continue
        side = sockets.index(ready[0])
        entry, exit_port = ports[side], ports[1-side]
        raw, addr = entry.sock.recvfrom(1515)
        when = now()
        need(addr[:3] == (entry.interface, 0x88b6, socket.PACKET_HOST))
        output = relay.frame(side, when, raw)
        entry.rx.add(raw)
        if total <= 65536 or int.from_bytes(raw[54:62], "big") in capture:
            need(len(samples) < 100)
            samples.append(dict(us=when, raw=b64encode(raw).decode("ascii")))
        send_time = now()
        need(relay.current(send_time))
        need(exit_port.sock.send(output) == len(output))
        exit_port.tx.add(output)
        g = grants[-1]
        if not g[2]:
            g[3] = when
        g[2] += 1
        g[4] = send_time

    usage = resource.getrusage(resource.RUSAGE_SELF)
    result = dict(node=node, status="stopped", start_us=grants[0][0], end_us=now(),
                  user_us=round(usage.ru_utime*1e6), system_us=round(usage.ru_stime*1e6),
                  rss_kib=usage.ru_maxrss, bytes=0, duplicates=0, events={}, samples=samples,
                  ports=[p.report() for p in ports], transit=dict(library=library, grants=grants))
    with Path(f"/tmp/node-{node}.json").open("x") as f:
        print(json.dumps(result, sort_keys=True), file=f)


if __name__ == "__main__":
    with ExitStack() as stack:
        run(stack)
    print("stopped", flush=True)
