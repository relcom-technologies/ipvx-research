"""The N08 barrier: drop everything the Helios user sends off this host, for a bounded time.

One nftables table of our own, added and removed as a whole. It matches the
user of the sending socket, not addresses: the upstreams sit behind changing
addresses, and no other process of the stand is touched. Loopback stays open.
The rule reads the user from a set whose only element expires, so the traffic is
released even if this process is killed. Linux and root only; importing does nothing.
"""
from hashlib import sha256
import json
import subprocess

from review import encode, need

TABLE = "ipvx_net001l_n08"
# Longer than the 1800 s after which N08 needs its last observation.
SECONDS = 2100
CONNECT_SECONDS = 5
CONNECT = "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()"


def execute(command, data=None):
    return subprocess.run(command, input=data, text=True, timeout=10, check=True, stdout=subprocess.PIPE,
                          stdin=subprocess.DEVNULL if data is None else None, stderr=subprocess.DEVNULL).stdout


def connect(uid, host, port, *, python="/usr/bin/python3"):
    """One TCP connection as the Helios user. Root is not covered by the barrier and would prove nothing."""
    try:
        return subprocess.run([python, "-I", "-c", CONNECT, host, str(port)], timeout=2*CONNECT_SECONDS, user=uid,
                              group=65534, extra_groups=[], env={}, cwd="/", stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def listeners(port):
    """Users of all IPv4 sockets listening on this port, from the kernel's own table."""
    with open("/proc/net/tcp") as file:
        rows = [line.split() for line in file.readlines()[1:]]
    return {int(row[7]) for row in rows if row[3] == "0A" and int(row[1].split(":")[1], 16) == port}


def canonical(value):
    """The ruleset without what changes by itself: counters, remaining lifetimes and used quota."""
    if type(value) is list:
        return [canonical(item) for item in value]
    if type(value) is not dict:
        return value
    return {k: {n: v for n, v in item.items() if n not in ("packets", "bytes")}
            if k == "counter" and type(item) is dict else canonical(item)
            for k, item in value.items() if k not in ("expires", "used")}


class Barrier:
    """upstreams are the two (host, port) pairs of the approved LC binding: execution, then consensus."""

    def __init__(self, uid, upstreams, *, endpoint_port=8545, seconds=SECONDS, execute=execute, connect=connect,
                 listeners=listeners):
        need(type(uid) is int and uid > 0 and len(upstreams) == 2, "Helios user and two upstreams")
        self.uid, self.upstreams, self.port, self.seconds = uid, tuple(upstreams), endpoint_port, seconds
        self.execute, self.connect, self.listeners = execute, connect, listeners
        self._tried = False

    def _ruleset(self):
        return [item for item in json.loads(self.execute(["nft", "-j", "list", "ruleset"]))["nftables"]
                if "metainfo" not in item]

    def _present(self):
        return any(item.get("table", {}).get("name") == TABLE for item in self._ruleset())

    def check(self):
        """Before anything is paid for: the right user, no leftover table, both upstreams reachable."""
        need(self.listeners(self.port) == {self.uid}, "Helios does not run as the approved user")
        need(not self._present(), "leftover barrier")
        need(self.reachable() == (True, True), "upstreams unreachable")

    def rules(self):
        return sha256(encode(canonical(self._ruleset()))).digest()

    def up(self):
        need(not self._tried, "used barrier")
        need(self.listeners(self.port) == {self.uid}, "Helios does not run as the approved user")
        self._tried = True
        # "create" refuses an existing table and the kernel applies the whole text or nothing.
        self.execute(["nft", "-f", "-"], f"""
create table inet {TABLE}
add set inet {TABLE} blocked {{ type uid; flags timeout; timeout {self.seconds}s; }}
add element inet {TABLE} blocked {{ {self.uid} }}
add chain inet {TABLE} output {{ type filter hook output priority -120; policy accept; }}
add rule inet {TABLE} output oifname != "lo" meta skuid @blocked counter drop
""")

    def dropped(self):
        """Packets dropped so far. A barrier that has already expired is an error, not a zero."""
        ours = [item for item in self._ruleset() if TABLE in (
            item.get("table", {}).get("name"), *(row.get("table") for row in item.values()))]
        sets = [item["set"] for item in ours if "set" in item]
        need(len(sets) == 1 and len(sets[0].get("elem", ())) == 1, "barrier is down")
        counts = [e["counter"]["packets"] for item in ours if "rule" in item for e in item["rule"]["expr"]
                  if "counter" in e]
        need(len(counts) == 1, "barrier rule")
        return counts[0]

    def down(self):
        """Safe at any time, and again. Never removes a table that this object did not try to add."""
        if self._present():
            need(self._tried, "foreign barrier")
            self.execute(["nft", "delete", "table", "inet", TABLE])
            need(not self._present(), "barrier still up")

    def reachable(self):
        return tuple(self.connect(self.uid, host, port) is True for host, port in self.upstreams)
