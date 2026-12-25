"""Exercise n08_barrier.py with the real nftables in the disposable container of linux_trial.sh. No BCP evidence.

Two TCP listeners in a second namespace play the upstreams. A process under its
own user on 127.0.0.1:8545 plays Helios: per request it tries a new connection to
both and one byte on a stream that was open before. No RPC, TLS or real address.
"""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from linux_trial import guard
from n08_barrier import TABLE, Barrier, connect

UID, OTHER, SPACE = 60010, 60011, "n08-trial-peer"
PEERS = (("192.0.2.2", 19443), ("192.0.2.2", 19444))
SERVER = """
import selectors, socket, sys
s = selectors.DefaultSelector()
for port in map(int, sys.argv[1:]):
    s.register(socket.create_server(("192.0.2.2", port)), 1, True)
print("ready", flush=True)
while True:
    for key, _ in s.select():
        if key.data:
            s.register(key.fileobj.accept()[0], 1, False)
        else:
            try: data = key.fileobj.recv(1)
            except OSError: data = b""
            if data: key.fileobj.send(data)
            else: s.unregister(key.fileobj); key.fileobj.close()
"""
HELIOS = """
import socket, sys
peers = [("192.0.2.2", int(p)) for p in sys.argv[1:]]
old = socket.create_connection(peers[0], 2); old.settimeout(1)
def fresh(peer):
    try: socket.create_connection(peer, 1).close(); return "1"
    except OSError: return "0"
def stream():
    try: old.send(b"x"); return "1" if old.recv(1) else "0"
    except OSError: return "0"
server = socket.create_server(("127.0.0.1", 8545))
print("ready", flush=True)
while True:
    client = server.accept()[0]
    with client: client.sendall("".join([*map(fresh, peers), stream()]).encode())
"""


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def ip(*args):
    subprocess.run(["ip", *args], check=True, timeout=5)


def ask():
    with socket.create_connection(("127.0.0.1", 8545), 2) as client:
        client.settimeout(10)
        return client.recv(3).decode()


def start(argv, **options):
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True, **options)
    need(child.stdout.readline() == "ready\n", "fixture did not start")
    return child


def crash():
    """Install an eight-second barrier and die before anything can remove it."""
    Barrier(UID, PEERS, seconds=8).up()
    os.kill(os.getpid(), signal.SIGKILL)


def main():
    guard()
    ports, children = [str(port) for _, port in PEERS], []
    ip("netns", "add", SPACE)
    try:
        ip("link", "add", "n08a", "type", "veth", "peer", "name", "n08b", "netns", SPACE)
        ip("addr", "add", "192.0.2.1/30", "dev", "n08a")
        ip("link", "set", "n08a", "up")
        ip("-n", SPACE, "addr", "add", "192.0.2.2/30", "dev", "n08b")
        ip("-n", SPACE, "link", "set", "n08b", "up")
        children.append(start(["ip", "netns", "exec", SPACE, "/usr/bin/python3", "-I", "-c", SERVER, *ports]))
        children.append(start(["/usr/bin/python3", "-I", "-c", HELIOS, *ports], user=UID, group=65534,
                              extra_groups=[], cwd="/"))
        # A foreign table with a running counter must survive and must not change the hash.
        subprocess.run(["nft", "-f", "-"], check=True, text=True, input="""
create table inet foreign_trial
add chain inet foreign_trial output { type filter hook output priority 0; policy accept; }
add rule inet foreign_trial output counter accept
""")
        barrier = Barrier(UID, PEERS)
        barrier.check()
        before, open_answer = barrier.rules(), ask()
        need(open_answer == "111" and barrier.rules() == before, "baseline")
        started = time.monotonic()
        barrier.up()
        zero, blocked_answer, dropped = barrier.dropped(), ask(), barrier.dropped()
        need(zero == 0 and blocked_answer == "000" and dropped >= 3, "barrier does not block")
        others = [connect(uid, *PEERS[0]) for uid in (0, OTHER)]
        need(others == [True, True] and barrier.reachable() == (False, False), "barrier scope")
        try:
            Barrier(UID, PEERS).up()
        except subprocess.CalledProcessError:
            second = "refused"
        need(second == "refused" and barrier.dropped() >= dropped, "second barrier")
        barrier.down()
        barrier.down()
        seconds = round(time.monotonic() - started, 1)
        need(barrier.rules() == before and barrier.reachable() == (True, True) and ask()[:2] == "11", "recovery")

        killed = subprocess.run([sys.executable, "-B", __file__, "--crash"], timeout=10)
        need(killed.returncode == -signal.SIGKILL, "crash fixture")
        during = barrier.reachable()  # the first of the two connections gives up after five seconds
        time.sleep(4)
        after = barrier.reachable()
        try:
            barrier.dropped()
        except ValueError as err:
            expired = str(err)
        need(not during[0] and after == (True, True) and expired == "barrier is down", "timeout release")
        subprocess.run(["nft", "delete", "table", "inet", TABLE], check=True)
        need(barrier.rules() == before, "cleanup")
        print(json.dumps(dict(
            status="BARRIER_TRIAL", outcome="PASS", nft=subprocess.check_output(["nft", "--version"], text=True).strip(),
            helios_open=open_answer, helios_blocked=blocked_answer, packets_dropped=dropped, other_users_pass=others,
            barrier_seconds=seconds, installer_killed=dict(during=during, after_timeout=after)), indent=2))
    finally:
        subprocess.run(["nft", "delete", "table", "inet", "foreign_trial"], stderr=subprocess.DEVNULL)
        for child in children:
            child.kill()
            child.wait()
        subprocess.run(["ip", "link", "delete", "n08a"], stderr=subprocess.DEVNULL)
        ip("netns", "delete", SPACE)


if __name__ == "__main__":
    crash() if sys.argv[1:] == ["--crash"] else main()
