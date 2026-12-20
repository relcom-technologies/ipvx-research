"""Exercise bounded IXB2 ports against aged, synthetic, signed BCP views."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import registry17 as registry
import run15
import sites
from audit_bulk import BATCH, CHUNK, GRANT, TOTAL, PACKET, PCAP, require
from binding import Relay
from check_workers17 import fingerprint
from registry17 import BASE, ISSUE, T

TAIL = TOTAL-2*CHUNK
RETRY = 8_600_000


class Trial:
    def __init__(self, lab, paths, ends, row, tools, folder, stack, trace):
        self.lab, self.paths, self.row = lab, paths, row
        self.mode = row["mode"]
        self.stream = trace
        self.stream.write(PCAP)
        require(lab.us() == BASE, "fixture origin")
        self.hard = row["hard_until"] = lab.permit(0, 0)
        require(self.hard == lab.permit(0, 1) == T+1_000_000*(self.mode == "younger"), "age")
        self.contexts = tuple(p["context"] for p in paths)
        row["base"] = registry.issue(lab.view, lab.source, self.contexts)
        registry.authenticate(row["base"], lab.view, lab.source, self.contexts)
        go, library = tools
        self.ports, self.chains = {}, []
        for name in ("tx", "rx"):
            sending = name == "tx"
            cmd = [go] if (lab.source == 1) == sending else [*run15.PYTHON, run15.PORTS/"peer.py"]
            cmd.append("window-send" if sending else "window-receive")
            self.ports[name] = stack.enter_context(run15.process(cmd, folder/name))
            setup = run15.setup(lab.source, sending, row["sha256"], paths, ends)
            require(self.call(name, **setup, hard_until=self.hard) == {"ready": True}, "init")
        for lane, path in enumerate(paths):
            chain = []
            f, r = path["forward"], path["reverse"]
            for i in range(1, 7):
                relay = stack.enter_context(Relay(library, lane, i, TOTAL, path["nodes"],
                                                  path["context"], f[i-1]+f[i]+r[i]+r[i-1],
                                                  hard_until=self.hard))
                relay.grant(0, path["until"])
                chain.append(relay)
            self.chains.append(chain)
        self.until = GRANT
        self.queue = None

    def call(self, name, **cmd):
        port = self.ports[name]
        reply = port.request(**cmd)
        self.row["events"].append([name, cmd.get("now", 0), cmd["op"],
                                   fingerprint(cmd), fingerprint(reply)])
        if reply in ({"error": "STOP"}, {"done": True}):
            code = port.process.wait(timeout=1)
            self.row["exits"][name] = code
            require(code == int("error" in reply) and not port.process.stdout.read(1), "worker exit")
            del self.ports[name]
        return reply

    def refresh(self, start):
        lab = self.lab
        require(lab.permit(start, 1) == self.hard, "lost state")
        lab.renew(1)
        now = lab.us()-BASE
        require(now == start+14 and lab.permit(now, 1) == self.hard and now < self.until
                and all(r.current(now) for r in self.chains[1]), "expired during refresh")
        until = min(start+GRANT, self.hard)
        over = start == 7_500_000 and self.mode == "over"
        decisions = []
        if over:
            until = self.hard+1
        if until > self.until:
            for name in ("tx", "rx"):
                reply = self.call(name, op="grant", now=now, lane=1, until=until)
                decisions.append(reply == {"granted": True})
            for relay in self.chains[1]:
                try:
                    relay.grant(now, until)
                    decisions.append(True)
                except ValueError:
                    decisions.append(False)
            require(decisions == [not over]*8, "grant outcome")
            if not over:
                self.until = until
        else:
            require(until == self.until == self.hard, "grant regression")
            until = None
        self.row["grants"].append([start, now, until, decisions])

    def forward(self, now, lane, side, data, hold):
        raw = bytes.fromhex(data)
        order = -1 if side else 1
        nodes = self.paths[lane]["nodes"][::order]
        chain = self.chains[lane][::order]
        for j, (a, b) in enumerate(zip(nodes, nodes[1:])):
            require(self.lab.up_link(a, b), "disconnected ingress")
            self.stream.write(PACKET.pack(*divmod(now, 1_000_000), len(raw), len(raw)))
            self.stream.write(raw)
            if j == 6:
                return raw.hex()
            relay = chain[j]
            raw = relay.frame(side, now, raw)
            if hold and j == 3:
                self.queue = relay, raw
                return None
            require(relay.current(now), "relay output")

    def batch(self, now, lane, first):
        lab = self.lab
        require(lab.permit(now, lane) == self.hard, "batch limit")
        result = self.call("tx", op="send", now=now)
        require(result["lane"] == lane, "sender lane")
        end = min(first+BATCH, TOTAL)
        for pos, frame in zip(range(first, end, CHUNK), result["frames"], strict=True):
            final = pos+CHUNK == end
            hold = lane == 1 and final and self.mode in ("data", "after")
            ready = self.forward(now, lane, 0, frame, hold)
            if hold:
                return
            cmd = dict(op="data", lane=lane, frames=[ready])
            if lane == 1 and final and self.mode == "receive":
                self.queue = "rx", cmd
                return
            reply = self.call("rx", **cmd, now=now)
            require(bool(reply["ack"]) == final, "ACK position")
        if lane == 0 and end == TOTAL:
            self.row["lost"] = reply["ack"]
            lab.offline = True
            sites.refuse(lab.renew, 0)
            sites.check_cut(lab.options(lab.us()), lab.selected[1])
            return
        hold = lane == 1 and self.mode == "ack"
        wire = self.forward(now, lane, 1, reply["ack"], hold)
        if hold:
            return
        cmd = dict(op="ack", lane=lane, frame=wire)
        if lane == 1 and self.mode == "accept":
            self.queue = "tx", cmd
            return
        at = T-int(self.mode == "before") if lane else now
        require(lab.permit(at, lane) == self.hard and
                self.call("tx", **cmd, now=at)["end"] == end, "sender position")

    def expire(self):
        for at in (self.hard-1, self.hard):
            state = self.lab.boundary(at)
            active = [relay.current(at) for relay in self.chains[1]]
            self.row["boundary"].append([at, state, active])
        now = self.hard+int(self.mode == "after")
        if self.queue:
            target, output = self.queue
            if isinstance(target, str):
                require(self.call(target, **output, now=now) == {"error": "STOP"}, "late endpoint")
            else:
                release = target.current(now)
                self.row["held"] = [now, sha256(output).hexdigest(), release]
                require(not release, "late relay")
            self.queue = None
        for role in list(self.ports):
            self.call(role, op="finish", now=now)
        require(not self.ports, "unterminated workers")

    def exchange(self):
        for first in range(0, TAIL, BATCH):
            self.batch((first//BATCH+1)*100_000, 0, first)
        self.refresh(1_500_000)
        self.refresh(3_000_000)
        self.batch(3_200_000, 0, TAIL)
        if self.mode != "younger":
            self.lab.advance(ISSUE)
            revoked = registry.withdrawal(self.lab.view, self.lab.source)
            # No delivery. The issued bytes go only to the audit ledger.
            self.row["withheld"] = registry.issue(revoked, self.lab.source, self.contexts)
        for start in (4_500_000, 6_000_000, 7_500_000):
            self.refresh(start)
        if self.mode != "over":
            require(self.lab.permit(RETRY, 1) == self.hard and
                    self.call("tx", op="timeout", now=RETRY) == {"lane": 1}, "timeout")
            self.batch(RETRY, 1, TAIL)
        self.expire()


def trial(tools, root, source, mode, payload, seen):
    from verify17 import read

    case = root/f"{source}-{mode}"
    case.mkdir(mode=0o700)
    row = dict(source=source, mode=mode, sha256=sha256(payload).hexdigest(), withheld=None,
               grants=[], events=[], exits={}, boundary=[], held=None)
    stage = "opening"
    try:
        with run15.bounded():
            with ExitStack() as stack:
                lab = registry.Opening(source, mode, stack)
                stack.callback(run15.save, case/"control.json", lab.report)
                stack.callback(run15.write_new, case/"control.pcap", lab.capture)
                paths, ends = lab.admit(payload)
                folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                for name in ("tx", "rx"):
                    (folder/name).mkdir(mode=0o700)
                run15.write_new(folder/"tx"/"input", payload)
                stage = "init"
                with ExitStack() as children:
                    trace = children.enter_context((case/"bulk.pcap").open("xb"))
                    observer = Trial(lab, paths, ends, row, tools, folder, children, trace)
                    stage = "exchange"
                    observer.exchange()
                stage = "files"
                for path in (folder/"tx"/"input", folder/"rx"/"received"):
                    require(list(path.parent.iterdir()) == [path] and not path.is_symlink()
                            and path.is_file() and path.read_bytes() == payload, "file comparison")
                row["file_sha256"] = sha256((folder/"rx"/"received").read_bytes()).hexdigest()
                run15.save(case/"trial.json", row)
            stage = "audit"
            return read(root, source, mode, seen=seen)
    except BaseException as exc:
        run15.save(case/"stopped.json", dict(stage=stage, error=type(exc).__name__, partial=row))
        raise


def series(go, library, root):
    require(all(p.is_absolute() and p.is_file() for p in (go, library)), "tool paths")
    inputs = run15.public_files()
    root.mkdir(mode=0o700)
    for source, payload in inputs.items():
        run15.write_new(root/f"input-{source}", payload)
    seen = set()
    for source, mode in registry.CASES:
        print(source, mode, flush=True)
        result = trial((go, library), root, source, mode, inputs[source], seen)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage: run17.py ABSOLUTE_GO_PEER ABSOLUTE_C_RELAY NEW_DIRECTORY")
    series(*(Path(s) for s in sys.argv[1:]))
