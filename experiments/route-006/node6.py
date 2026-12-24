"""One local ROUTE-006 watchdog and its replaceable BCP routing child."""
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import select
import signal
import socket
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile6 import (ATTEMPTS, END, FAIL, GAP, HALT, HELLO, PEERS, PEER_LINKS, REFRESH,
                      REPORT_DOMAIN, RETRY, SLACK, canonical, check, initiates, mac, startup, view)
import worker
from bcp.journal import Journal
from bcp.wire import Reject, digest
from mesh import drop


class Router(worker.Speaker):
    schema = "ROUTE-006/node/1"
    domain = REPORT_DOMAIN
    failures = FAIL

    def discover(self, peer):
        return initiates(self.n, peer)

    def needs_probe(self, peer):
        return self.discover(peer) and peer not in self.sessions

    def ready(self):
        return set(self.sessions) == set(self.ports)

    def first_probe(self):
        return self.started+HELLO

    def __init__(self, n, keys, ports, config, journal):
        super().__init__(n, keys, ports, dict(roster=config["roster"],
                                            origin=config["origin"], quiet=False), journal)
        self.restart = config["restart"]

    def boot(self, generation):
        check(not self.sessions and not self.core._sessions and not self.core._routes,
              "session or route persisted across boot")
        self.started = self.us()
        self.event(self.started, "boot", generation)

    def event(self, at, *args):
        check(0 <= at <= END+SLACK and len(self.log["events"]) < 1024, "router event bound")
        self.log["events"].append([at, *args])

    def rx(self, peer):
        old = self.sessions.get(peer)
        previous = self.core._hello_at
        try:
            super().rx(peer)
        except Reject as err:
            t, op, sender, h = self.log["events"][-1]
            # Admit only a rate rejection. The offline replay also requires the
            # exact wire kind, reason and preceding receiver-local HELLO.
            if not (op == "rx" and sender == peer and err.code == "POLICY_DENIED"
                    and previous is not None and 0 <= t/1e6-previous < 1
                    and previous == self.core._hello_at):
                raise
            self.event(self.us(), "reject", peer, h, err.code)
            return
        if self.sessions.get(peer) != old:
            self.seq[peer] = 0

    def run_generation(self, generation):
        self.boot(generation)
        crash = self.restart and generation == 0
        stop = HALT if crash else END
        by_port = {s: peer for peer, s in self.ports.items()}
        probe = self.first_probe()
        timers = []
        if self.n in (1, 2):
            timers = sorted([(self.started+t, "send", j) for j, t in enumerate(ATTEMPTS)] +
                            [(self.started+t, "export", j) for j, t in enumerate(REFRESH)])
        while (now := self.us()) < stop:
            pending = [peer for peer in self.ports if self.needs_probe(peer)]
            if pending and now >= probe:
                check(now-probe <= SLACK, "late discovery")
                for peer in pending:
                    self.hello(peer)
                probe += RETRY
                continue
            if timers and now >= timers[0][0]:
                due, op, j = timers.pop(0)
                check(now-due <= SLACK, "late application timer")
                if op == "send":
                    self.send(j)
                else:
                    self.export()
                continue
            due = min(stop, probe if pending else stop, timers[0][0] if timers else stop)
            for s in select.select(list(by_port), [], [], (due-now)/1e6)[0]:
                self.rx(by_port[s])
        check(not timers and self.ready(), "incomplete generation")
        self.event(self.us(), "halt" if crash else "finish", generation)


def while_absent(n, ports, origin, until, log):
    by_port = {s: peer for peer, s in ports.items()}
    while (now := worker.clock()-origin) < until:
        for port in select.select(list(by_port), [], [], (until-now)/1e6)[0]:
            p = by_port[port]
            raw, address = port.recvfrom(1515)
            t = worker.clock()-origin
            check(0 <= t < END and address[:2] == (f"r{n}p{p}", 0x88b5)
                  and address[2] in (0, 1) and raw[6:12] == mac(p), "offline port")
            h = digest(raw).hex()
            log.extend([[t, "rx", p, h], [t, "drop", p, h]])
            check(len(log) <= 1024, "offline event bound")


def child(n, keys, ports, config, generation, segment, router=Router):
    # Only this child instantiates Core. The watchdog never opens its journal.
    with closing(Journal(f"/tmp/local-{n}.sqlite")) as journal:
        actor = router(n, keys, ports, config, journal)
        if generation:
            saved = journal.db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
            check(saved == (actor.point.encode(),), "missing checkpoint at restart")
        actor.run_generation(generation)
        with segment.open("xb") as file:
            file.write(canonical(actor.log["events"]))
        if config["restart"] and generation == 0:
            os.kill(os.getpid(), signal.SIGKILL)


def supervise(n, keys, ports, config, router=Router):
    origin, restart = config["origin"], config["restart"]
    check(set(config) == {"origin", "roster", "restart"} and type(origin) is int
          and type(restart) is bool and (not restart or any(n in f for f in router.failures.values())),
          "bad setup")
    state = view(config["roster"])
    check(config["roster"][n-1] == worker.public_keys(*keys), "unbound local keys")
    events = []
    report = dict(schema=router.schema, node=n, restart=restart,
                  checkpoint=state.packet.checkpoint.encode().hex(), events=events)
    check(worker.clock() < origin, "late wrapper")
    print("READY", flush=True)
    sys.stdout.close()
    due = startup(n)
    try:
        for generation in range(1+int(restart)):
            while_absent(n, ports, origin, due, events)
            segment = Path(f"/tmp/router-{n}-{generation}.json")
            pid = os.fork()
            if pid == 0:
                try:
                    child(n, keys, ports, config, generation, segment, router)
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)
            _, status = os.waitpid(pid, 0)
            observed = worker.clock()-origin
            crash = generation == 0 and restart
            check(os.waitstatus_to_exitcode(status) == (-signal.SIGKILL if crash else 0),
                  "unexpected child exit")
            check(segment.is_file() and not segment.is_symlink() and segment.stat().st_size <= 262144,
                  "child log")
            events.extend(json.loads(segment.read_bytes()))
            if crash:
                events.append([observed, "down", int(signal.SIGKILL)])
                due = observed+GAP
        check(len(events) <= 1024, "local event bound")
    finally:
        report["signature"] = keys[0].sign(router.domain+canonical(report)).hex()
        with Path(f"/tmp/node-{n}.json").open("xb") as file:
            file.write(canonical(report)+b"\n")


def main(router=Router):
    drop()
    n = int(sys.argv[1])
    check(n in PEERS, "unknown node")
    keys = worker.Ed25519PrivateKey.generate(), worker.X25519PrivateKey.generate()
    with ExitStack() as stack:
        ports = {}
        for peer, fd in zip(PEER_LINKS[n], sys.argv[2:], strict=True):
            s = stack.enter_context(socket.socket(fileno=int(fd)))
            check(s.family == socket.AF_PACKET and s.type == socket.SOCK_RAW and
                  s.getsockname()[:2] == (f"r{n}p{peer}", 0x88b5), "unbound port")
            s.setblocking(False)
            ports[peer] = s
        print(canonical(worker.public_keys(*keys)).decode("ascii"), flush=True)
        setup = sys.stdin.buffer.readline(16_384)
        check(setup.endswith(b"\n") and not sys.stdin.buffer.read(1), "extra startup input")
        sys.stdin.close()
        supervise(n, keys, ports, json.loads(setup), router)


if __name__ == "__main__":
    main()
