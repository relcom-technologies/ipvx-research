"""Linux-only NET-001-L N08 rehearsal. Never target a real reader or host.

Run exclusively with the disposable --network none recipe in README.md.
No external endpoint, command, port or rule is accepted from a caller.
"""
from contextlib import contextmanager, closing
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import platform
import signal
import socket
import subprocess
import sys
import threading
import time

from adapters.bcp02.store import Store
from bcp.wire import Reject
from lightclient.bcp02.light import LightAdapter
from lightclient.bcp02.tests.test_light import LightChain
from snapshots import SnapshotPort


TABLE = "ipvx_n08_fixture"
PEERS = (("127.0.0.1", 19443), ("::1", 19444))
NFT = "/usr/sbin/nft"
IP = "/sbin/ip"


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def command(*args, data=None):
    return subprocess.check_output(args, input=data, text=True, timeout=2)


def rules():
    return [item for item in json.loads(command(NFT, "-j", "list", "ruleset"))["nftables"]
            if "metainfo" not in item]


def guard():
    # The fixture must not run in a host namespace, on the stand, or on
    # a general Docker bridge. The lab container starts with no nft tables.
    check(Path("/.dockerenv").is_file() and os.statvfs("/").f_flag & os.ST_RDONLY,
          "disposable read-only container required")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    check(int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2 and
          all(int(status[key], 16) == 1 << 12 for key in ("CapEff", "CapBnd")), "capability scope")
    links = json.loads(command(IP, "-j", "link"))
    check([link["ifname"] for link in links if "UP" in link["flags"]] == ["lo"], "external link")
    for version in ("-4", "-6"):
        check(json.loads(command(IP, "-j", version, "route", "list")) == [], "external route")
        check(all(link["ifname"] == "lo" or not link.get("addr_info")
                  for link in json.loads(command(IP, "-j", version, "addr", "show"))), "external address")
    check(rules() == [], "nonempty firewall")


def install(seconds):
    guard()
    check(seconds in (3, 12), "fixture timer")
    # Exclusive, atomic batch. Set expiry releases traffic even if the
    # installing process is killed. No input, forwarding or policy change.
    command(NFT, "-f", "-", data=f"""
create table inet {TABLE}
add set inet {TABLE} blocked {{ type inet_service; flags timeout; timeout {seconds}s; }}
add element inet {TABLE} blocked {{ 19443, 19444 }}
add chain inet {TABLE} output {{ type filter hook output priority -120; policy accept; }}
add rule inet {TABLE} output oifname "lo" ip daddr 127.0.0.1 tcp dport @blocked counter drop
add rule inet {TABLE} output oifname "lo" ip6 daddr ::1 tcp dport @blocked counter drop
""")


def counters():
    rows = rules()
    check([row["table"]["name"] for row in rows if "table" in row] == [TABLE], "table scope")
    values = [expr["counter"]["packets"] for row in rows if "rule" in row
              for expr in row["rule"]["expr"] if "counter" in expr]
    check(len(values) == 2, "counter scope")
    return values


def restore():
    # Only ever remove the fixture's table inside this disposable container.
    command(NFT, "delete", "table", "inet", TABLE)
    guard()


@contextmanager
def barrier():
    install(12)
    try:
        check(counters() == [0, 0], "dirty counters")
        yield
    finally:
        restore()


class Peer:
    """One local TCP endpoint. Probe new connections and already open streams."""

    def __init__(self, address):
        self.address = address
        self.family = socket.AF_INET6 if address[0] == "::1" else socket.AF_INET
        self.listener = socket.socket(self.family, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.settimeout(1)
        self.listener.bind(self.address)
        self.listener.listen(4)

    def close(self):
        self.listener.close()

    @contextmanager
    def open(self):
        with socket.socket(self.family, socket.SOCK_STREAM) as client:
            client.settimeout(0.2)
            client.connect(self.address)
            server, _ = self.listener.accept()
            with server:
                server.settimeout(0.2)
                yield client, server

    @staticmethod
    def exchange(pair):
        client, server = pair
        client.sendall(b"x")
        try:
            check(server.recv(1) == b"x", "unexpected peer EOF")
        except TimeoutError:
            return False
        return True

    def reachable(self):
        try:
            with self.open() as pair:
                return self.exchange(pair)
        except TimeoutError:
            return False


def probe(peers):
    return [peer.reachable() for peer in peers]


class FixtureRPC(BaseHTTPRequestHandler):
    """Serve the public test chain, checking peer reachability on code reads."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        server = self.server
        batch = json.loads(raw)
        if any(item["method"] == "eth_getCode" for item in batch):
            server.code_batches += 1
            if not server.cached and not all(probe(server.peers)):
                self.send_error(503)
                return
        response = server.chain.light_exchange(None, "POST", self.path, raw, 1)
        encoded = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@contextmanager
def fixture(peers):
    with HTTPServer(("127.0.0.1", 8545), FixtureRPC) as server:
        server.chain = LightChain()
        server.peers = peers
        server.code_batches = 0
        server.cached = False
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(timeout=2)
            check(not worker.is_alive(), "reader fixture shutdown")


def elapsed(start):
    return (time.monotonic_ns() - start) // 1_000_000


def expected_refusal(port, age, origin, clock):
    clock[0] = origin + age
    try:
        port.read(port._reader.selection, now=clock[0], clock_trusted=True)
    except Reject as err:
        return err.code
    raise RuntimeError("served state after required failure")

def blackout(peers, cached):
    with fixture(peers) as server, closing(Store(":memory:", server.chain.light.fingerprint)) as store:
        origin = server.chain.points[1].timestamp
        clock = [origin + 800]
        port = SnapshotPort(LightAdapter(server.chain.light, store), server.chain.selection,
                            wall=lambda: clock[0], monotonic=lambda: clock[0] - origin)
        cp = port.poll(clock_trusted=True)
        check(cp == server.chain.points[1] and server.code_batches == 1, "initial LC fixture")
        server.cached = cached
        with peers[0].open() as four, peers[1].open() as six:
            streams = (four, six)
            check(all(Peer.exchange(pair) for pair in streams), "before outage")
            began = time.monotonic_ns()
            with barrier():
                blocked = [not Peer.exchange(pair) for pair in streams]
                check(all(blocked), "existing streams passed")
                check(probe(peers) == [False, False], "new connection passed")
                before = counters()
                check(min(before) >= 2, "missing stream or connection drops")
                try:
                    port.poll(clock_trusted=True, barrier=True)
                    first = "AVAILABLE"
                except Reject as err:
                    first = err.code
                after = counters()
                check(server.code_batches == 2, "must make exactly one required code read")
                if cached:
                    check(first == "AVAILABLE", "cache control")
                    verdict = "INCONCLUSIVE"
                    stale = []
                else:
                    check(first == "STATE_UNAVAILABLE" and all(b > a for a, b in zip(before, after)),
                          "unattributed outage")
                    stale = [expected_refusal(port, age, origin, clock) for age in (1800, 1801)]
                    check(stale == ["STATE_UNAVAILABLE", "STATE_STALE"], "wrong state at expiry")
                    verdict = "EXPECTED_LOCAL_REFUSALS"
                check(server.code_batches == 2, "extra query")
        duration = elapsed(began)
        check(probe(peers) == [True, True], "peer recovery failed")
        return dict(case="cached" if cached else "required", first=first, verdict=verdict,
                    age_1800_and_1801=stale, forced_code_batches=server.code_batches-1,
                    existing_streams_blocked=blocked, new_connections_blocked=[True, True],
                    packets_dropped_before_read=before, packets_dropped_after_read=after,
                    barrier_and_cleanup_ms=duration, peers_after=[True, True], rules_after=rules())


def interrupted(peers):
    # Fail after the installer's atomic commit, before any explicit removal.
    # The observer only verifies and removes the inert table after expiry.
    began = time.monotonic_ns()
    proc = subprocess.run([sys.executable, "-B", __file__, "--crash-fixture"], timeout=4)
    check(proc.returncode == -signal.SIGKILL, "unexpected installer exit")
    try:
        check(probe(peers) == [False, False], "unarmed kill test")
        dropped = counters()
        check(min(dropped) > 0, "missing kill test counters")
        time.sleep(3.2)
        check(probe(peers) == [True, True], "timeout did not release peers")
        recovered = elapsed(began)
    finally:
        restore()
    check(probe(peers) == [True, True], "cleanup check")
    return dict(case="installer_killed", signal="SIGKILL", set_timeout_ms=3000,
                packets_dropped=dropped, reachable_before_cleanup_ms=recovered,
                peers_after=[True, True], rules_after=rules())


def main():
    guard()
    if sys.argv[1:] == ["--crash-fixture"]:
        install(3)
        os.kill(os.getpid(), signal.SIGKILL)
    check(not sys.argv[1:], "fixture accepts no inputs")
    with closing(Peer(PEERS[0])) as four, closing(Peer(PEERS[1])) as six:
        peers = (four, six)
        check(probe(peers) == [True, True], "baseline failed")
        cases = [blackout(peers, False), blackout(peers, True), interrupted(peers)]
    guard()
    print(json.dumps(dict(scope="loopback fixture only", net_001_l="NOT_RUN",
                          chain="synthetic", header_age_clock="simulated", firewall_clock="monotonic",
                          kernel=platform.release(), machine=platform.machine(),
                          python=platform.python_version(), nft=command(NFT, "--version").strip(),
                          source_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                          cases=cases), indent=2))


if __name__ == "__main__":
    main()
