"""Local stand-ins for the links and clocks around case_processes.py. Tests only.

Each child is a real process. A link is a pair of datagram sockets through this
parent, which copies every frame to the capture process. All children share one
test clock and take a turn only when asked, so a run repeats exactly. With
free=True they run on their own in real time instead, as they would on a stand.
No namespace, packet socket, privilege drop or kernel drop counter is exercised.
"""
import errno
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
from types import SimpleNamespace

if __name__ == "__main__":
    HERE = Path(__file__).resolve().parent
    sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from case_processes import CaseProcesses, popen
from review import need
from runners.bcp02.common import NEIGHBORS, NODES

CLOCK = struct.Struct("<qd")
IFINDEX = dict(a0=1, r0=2, r1=3, b0=4)
PEER_GONE = (errno.ECONNRESET, errno.EPIPE, errno.ECONNREFUSED, errno.ENOTCONN, errno.EDESTADDRREQ)
LINK = dict(a0="L1", r0="L1", r1="L2", b0="L2")


def link_pair():
    pair = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    for end in pair:
        end.setblocking(False)
        for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
            end.setsockopt(socket.SOL_SOCKET, option, 1 << 18)
    return pair


class SocketPort:
    """The part of PacketPort that serve() and the F node use."""

    def __init__(self, name, fd, *, capture):
        self.sock, self.ifindex, self.capture, self.count = socket.socket(fileno=fd), IFINDEX[name], capture, 0
        self.sock.setblocking(False)

    def fileno(self):
        return self.sock.fileno()

    def recv(self):
        raw = self.sock.recv(65535)
        self.count += 1
        return raw

    def send(self, raw):
        need(self.sock.send(raw) == len(raw), "partial send")

    def statistics(self):
        """Since the last call, like PACKET_STATISTICS."""
        count, self.count = self.count, 0
        return dict(packets=count, drops=0, unfiltered=self.capture)


class LocalCases(CaseProcesses):
    """CaseProcesses with this file as the child program and the parent as both wires."""

    def __init__(self, directory, *, wall, monotonic, free=False, **options):
        self.free, self.wall = free, wall
        self.ends, self.inject = {}, []
        self.synced = set()
        self.clock = tempfile.TemporaryFile()
        super().__init__(directory, launch=self._launch, monotonic=monotonic, **options)
        self._set_clock()
        self.open_captures()

    def _set_clock(self):
        os.pwrite(self.clock.fileno(), CLOCK.pack(self.wall(), self.monotonic()), 0)

    def _launch(self, name, path, config, folder, fds, stderr):
        if any((config["role"] == "capture", port) in self.ends for port in config["ports"]):
            self._carry()  # a restart: what the old process sent must still reach the capture
        pairs = {port: link_pair() for port in config["ports"]}
        for port, (mine, _) in pairs.items():
            old = self.ends.pop((config["role"] == "capture", port), None)
            if old is not None:
                old.close()  # frames sent while B was down are lost, as on a real socket
            self.ends[config["role"] == "capture", port] = mine
        config.update(sockets={port: theirs.fileno() for port, (_, theirs) in pairs.items()}, clock=self.clock.fileno(),
                      free=self.free)
        try:
            return popen([sys.executable, str(Path(__file__).resolve())], path, config, folder,
                         (*fds, *config["sockets"].values(), config["clock"]), stderr)
        finally:
            for _, theirs in pairs.values():
                theirs.close()

    def receive(self, child, event):
        if event["decision"] == "SYNCED":
            self.synced.add(child["name"])
        else:
            super().receive(child, event)

    def tick(self):
        """After the clock moved: let every child take turns until no frame is under way."""
        self._set_clock()
        if self.free:
            self._carry()
            self.step()
            return
        for _ in range(500):
            self.synced.clear()
            for child in self.children.values():
                self.write(child, "SYNC")
            self._wait(lambda: self.synced == set(self.children), 20)
            if not self._carry():
                break
        else:
            raise AssertionError("unbounded transport loop")
        self.step()

    def _carry(self):
        moved = [(port, raw) for port, raw in self.inject]
        self.inject.clear()
        for (capture, port), end in list(self.ends.items()):
            closed = False
            while not capture:
                try:
                    moved.append((port, end.recv(65535)))
                except BlockingIOError:
                    break
                except ConnectionResetError:
                    # Reported once when the node stops. Frames it sent before may still follow.
                    if closed:
                        break
                    closed = True
        for port, raw in moved:
            self._deliver(True, "a0" if LINK[port] == "L1" else "b0", raw)
            self._deliver(False, NEIGHBORS[port][1], raw)
        return bool(moved)

    def _deliver(self, capture, port, raw):
        try:
            self.ends[capture, port].send(raw)
        except OSError as err:
            # A stopped node receives nothing. Any other failure, or any at the capture, is a lost frame.
            if capture or err.errno not in PEER_GONE:
                raise

    def _cut(self, link):
        self._carry()  # frames of a node that has just stopped may still lie in this process
        return super()._cut(link)

    def close(self):
        super().close()
        for end in self.ends.values():
            end.close()
        self.clock.close()


def child(path):
    import integration.bcp02.runtime as runtime
    import runners.bcp02.common as common
    import stand_node

    c = json.loads(Path(path).read_bytes())

    def read():
        return CLOCK.unpack(os.pread(c["clock"], CLOCK.size, 0))

    def wall():
        return read()[0]

    def monotonic():
        return read()[1]

    # F's event log and the core's elapsed time must follow the shared clock too.
    common.time = SimpleNamespace(time=wall, monotonic=monotonic)
    runtime.time = SimpleNamespace(monotonic=monotonic)
    ports = {name: SocketPort(name, fd, capture=c["role"] == "capture") for name, fd in c["sockets"].items()}
    key = None if c["role"] == "capture" else json.loads(Path(c["key"]).read_bytes())
    stand_node.run(c, ports, key=key, clock=lambda: dict(now=wall(), monotonic=monotonic(), clock_trusted=True),
                   wall=wall, monotonic=monotonic, lockstep=None if c["free"] else lambda: stand_node.say(dict(decision="SYNCED")))


if __name__ == "__main__":
    child(sys.argv[1])
