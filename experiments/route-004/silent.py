"""One real transit worker and a serial driver with independent receiving taps."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import signal
from struct import pack
import sys
import time
import traceback

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"route-003")]
from mesh import Circuit, Trial, drop, elapsed, occupancy
from retry import Flow, LIMIT, WAIT, response
from topology import (PATHS, PEER_LINKS, PROFILE, check, connection, handshakes, mac, path,
                      payload, tag)
from bcp import build
from bcp.wire import digest, ethernet

RELAY = 7


def worker(lab):
    """Continue the established sessions and sequence numbers for relay 7."""
    ports = {}
    for (n, peer), sock in lab.circuit.ports.items():
        if n == RELAY:
            ports[peer] = sock
        else:
            sock.close()
    for sock in lab.circuit.taps.values():
        sock.close()
    lab.circuit.out.close()
    check(len(ports) == 2, "relay ports")
    core = lab.cores[RELAY]
    while True:
        ready, _, _ = select.select(list(ports.values()), [], [], 5)
        check(len(ready) == 1, "relay timeout or simultaneous traffic")
        raw = ready[0].recv(1515)
        decision = core.receive(raw, **elapsed(lab.us()))
        check(decision.action == "FORWARD" and decision.plaintext is None, "relay admission")
        f = decision.frame
        index = f.fields["hop_index"]+1
        peer = f.fields["path"][index+1]
        outgoing = build.rewrap(f, lab.session[RELAY, peer], lab.seq(RELAY, peer),
                                index, lab.signers[RELAY])
        data = ethernet(mac(peer), mac(RELAY), outgoing.encode())
        check(ports[peer].send(data) == len(data), "relay send")


class Silent(Trial):
    def isolate(self):
        # Linux, single-threaded, public keys and in-memory journals only.
        # Neither process uses the other process's copy of an active journal.
        self.pid = os.fork()
        if self.pid == 0:
            try:
                worker(self)
            except BaseException:
                traceback.print_exc()
            os._exit(1)
        for peer in PEER_LINKS[RELAY]:
            self.circuit.ports[RELAY, peer].close()
        del self.signers[RELAY], self.cores[RELAY]

    def stop(self):
        check(self.pid > 0, "missing relay")
        os.kill(self.pid, signal.SIGKILL)
        pid, status = os.waitpid(self.pid, 0)
        self.pid = None
        check(pid > 0 and os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL,
              "unconfirmed relay exit")
        self.report.update(kill_confirmed_us=self.us(), killed=RELAY, signal="SIGKILL")

    def tap(self, a, b):
        wire, address = self.circuit.taps[b, a].recvfrom(1515)
        check(address[:2] == (self.circuit.name(b, a), 0x88b5) and
              address[2] == 0 and wire[:12] == mac(b)+mac(a), "relay tap direction")
        stamp = self.circuit.anchor+self.us()
        self.circuit.wall.append(time.time_ns()//1000)
        check(stamp > self.circuit.last, "tap time")
        self.circuit.last = stamp
        self.circuit.out.write(pack("<IIII", *divmod(stamp, 1_000_000), len(wire), len(wire))+wire)
        self.circuit.out.flush()
        self.frames.append([a, b, len(wire)])
        return wire

    def transit(self, a, b, frame, deadline):
        raw = ethernet(mac(RELAY), mac(a), frame.encode())
        check(self.circuit.ports[a, RELAY].send(raw) == len(raw), "short relay input")
        check(self.tap(a, RELAY) == raw, "relay input changed")
        self.observed.append(self.us())
        # Wait on the next ingress and the requester's two receive sockets.
        # No process handle, stop notification or fault mode enters this wait.
        incoming = self.circuit.ports[b, RELAY]
        watched = [incoming]+[sock for (n, _), sock in self.circuit.ports.items()
                              if n == self.source]
        while True:
            left = deadline-self.us()
            if left <= 0:
                return None
            ready = select.select(watched, [], [], left/1e6)[0]
            if ready:
                check(ready == [incoming], "unscheduled endpoint traffic")
                break
        wire = self.tap(RELAY, b)
        check(wire == incoming.recv(1515), "relay output changed")
        self.observed.append(self.us())
        decision = self.cores[b].receive(wire, **elapsed(self.observed[-1]))
        check(decision.action == "FORWARD" and decision.plaintext is None and
              decision.frame.fields["immutable"] == frame.fields["immutable"], "relay output")
        return decision

    def send(self, j, *, forward=None, retry=False):
        receipt = forward is not None
        a = 3-self.source if receipt else self.source
        b = 3-a
        message, data = tag("message", self.source, j), payload(self.source, j)
        rh = digest(data)
        plain = build.receipt_plaintext(self.source, message, rh, 1) if receipt else data
        kind = 6 if receipt else 5
        up = self.up(a)
        check(len(up) == 2, "first hop down")
        at = self.us()
        clock = elapsed(at)
        if receipt:
            route = response(self.cores[a], (connection(a, b), 1), forward, len(plain)+16,
                             up=up, **clock)
        else:
            del clock["monotonic"]
            if retry:
                route = self.flow.retry(at, up=up, **clock)
            else:
                route = self.flow.initial(at, len(plain)+16, up=up, **clock)
        frame = build.packet(PROFILE, kind, self.snap.checkpoint, self.snap.nodes[a], self.snap.nodes[b],
                             self.snap.connections[connection(a, b)], message, secrets.token_bytes(32),
                             plain, route.nodes, route.edges, route.session, self.seq(a, route.nodes[1]),
                             0, self.signers[a], self.signers[a],
                             X25519PublicKey.from_public_bytes(self.snap.nodes[b].encryption_key),
                             issued=clock["now"], expires=clock["now"]+60, request_hash=rh)
        sent = self.us()
        if not (receipt or retry):
            self.flow.start(sent, route.nodes, message, data)
        pending = self.flow.pending
        check((pending.message, pending.digest) == (message, rh), "request changed")
        deadline = pending.sent+(LIMIT if pending.retry else WAIT)
        check(self.us() < deadline, "expired before send")
        item = dict(kind=kind, j=j, picked_us=at, sent_us=sent, path=list(route.nodes), cost=route.cost)
        self.deliveries.append(item)
        if j == 1 and not receipt:
            self.report["retry_us" if retry else "sent_us"] = sent
        i = 0
        while i < 7:
            src, dst = route.nodes[i:i+2]
            if dst == RELAY:
                dst = route.nodes[i+2]
                outcome = self.transit(src, dst, frame, deadline)
                if outcome is None:
                    item.update(disposition="NO_REPLY", end_us=self.us())
                    return None
                i += 2
            else:
                outcome = self.transmit(src, dst, frame, "DELIVER" if dst == b else "FORWARD")
                i += 1
            if dst != b:
                check(outcome.plaintext is None, "plaintext at relay")
                peer = route.nodes[i+1]
                frame = build.rewrap(outcome.frame, self.session[dst, peer], self.seq(dst, peer),
                                     i, self.signers[dst])
        end = self.us()
        check(outcome.plaintext == plain and end <= deadline, "late or changed delivery")
        item.update(disposition=outcome.disposition, end_us=end)
        if receipt:
            check(self.flow.finish(end, outcome), "late confirmation")
        return outcome.frame.fields["path"]

    def exchange(self, j, *, retry=False, before_receipt=None):
        forward = self.send(j, retry=retry)
        if forward is None:
            return False
        if before_receipt:
            before_receipt()
        return self.send(j, forward=forward) is not None

    def run_silent(self, mode):
        del self.report["updates"]
        self.report.update(schema="ROUTE-004/1", mode=mode)
        for i, pairs in enumerate(handshakes()):
            if i:
                time.sleep(1.02)
            for a, b in pairs:
                self.establish(a, b)
        self.propagate(2)
        self.propagate(1)
        self.report["occupancy"] = occupancy(self.cores)
        for n in (1, 2):
            candidates = self.cores[n].routes(**elapsed(self.us()))
            check([(n,)+f.fields["path"] for f in candidates] ==
                  [p if n == 1 else p[::-1] for p in PATHS], "all paths")
        self.flow = Flow(self.cores[self.source], 3-self.source, (connection(self.source, 3-self.source), 1))
        self.isolate()
        try:
            check(self.exchange(0), "healthy control")
            if mode == "data":
                self.stop()
            check(not self.exchange(1, before_receipt=self.stop if mode == "receipt" else None),
                  "unexpected confirmation")
            timeout = self.report["timeout_us"] = self.us()
            check(timeout >= self.flow.pending.sent+WAIT, "premature timeout")
            ordinary = self.route(self.source, 224, 0)
            self.report["ordinary"] = list(ordinary.nodes)
            check(ordinary.nodes == path(3, 0, self.source), "control changed")
            check(self.exchange(1, retry=True), "retry failed")
            check(self.exchange(2), "hold failed")
        finally:
            if self.pid:
                self.stop()
        check(self.us() < self.flow.until and self.report["retry_us"]-self.report["sent_us"] <= 1_500_000,
              "retry timing")
        check(all(p["path"] == list(path(23 if p["sent_us"] >= self.report["retry_us"] else 3,
                                         0, self.source if p["kind"] == 5 else 3-self.source))
                  for p in self.deliveries), "wrong path")
        check([p["disposition"] for p in self.deliveries] == ["NEW", "RECEIPT"] +
              (["NO_REPLY", "NEW"] if mode == "data" else ["NEW", "NO_REPLY", "DUPLICATE"]) +
              ["RECEIPT", "NEW", "RECEIPT"], "application ledger")
        check(self.cores[self.source].journal.db.execute(
            "SELECT COUNT(*) FROM receipts WHERE phase=1").fetchone() == (3,) and
            self.cores[3-self.source].journal.db.execute(
            "SELECT COUNT(*) FROM deliveries").fetchone() == (3,), "journal totals")
        return self.report


if __name__ == "__main__":
    check(Path.cwd() == Path("/tmp") and len(sys.argv) == 211 and sys.argv[1] in ("1", "2")
          and sys.argv[2] in ("data", "receipt"), "trial arguments")
    drop()
    with ExitStack() as stack:
        trial = Silent(int(sys.argv[1]), Circuit(sys.argv[3:], stack), stack)
        with Path("decisions.json").open("x") as out:
            try:
                trial.run_silent(sys.argv[2])
            finally:
                print(json.dumps(trial.report, sort_keys=True, indent=2), file=out)
    print("DONE", flush=True)
