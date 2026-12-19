"""Long-lived offline routers. Only use trusted local project builds."""
from contextlib import ExitStack
from shutil import which
import signal
import subprocess
import tempfile

from mixed_pair import HERE, check, close_process, receive, send
from router_port import validate, view

PORTS = {7: (4, 13), 13: (7, 19)}


def expired(signum, frame):
    raise TimeoutError("transit router trial")


class Workers:
    def __init__(self, placement, task, binary, wasm, *, ports=None):
        self.ports = PORTS if ports is None else ports
        self.entry = "worker.mjs" if ports is None else "placements.mjs"
        self.stopped, self.resumed = set(), set()
        self.restart_started = False
        self.folders, self.cleanup = {}, {}
        check(len(placement) == len(self.ports) and all(k in ("go", "js", "wasm") for k in placement),
              "unknown transit placement")
        self.kinds = dict(zip(self.ports, placement, strict=True))
        self.task, self.binary, self.wasm = task, binary, wasm
        self.children, self.public = {}, {}
        self.ready, self.idle, self.times = {}, {}, {}
        self.controls = []
        self.finished = False

    def _launch(self, n, *, restart):
        kind = self.kinds[n]
        if kind == "go":
            command = [self.binary, "-test.run=^TestRouteNineChild$"]
            env = {"IPVX_ROUTE_NINE_CHILD": "1"}
        else:
            node = which("node")
            check(node is not None, "Node.js required")
            command = [node, HERE/"router-js"/self.entry, self.task, str(n),
                       "resume" if restart else "initial"]
            if kind == "wasm":
                command.append(self.wasm.resolve(strict=True))
            env = {}
        p = subprocess.Popen(command, cwd=self.folders[n], env=env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.cleanup[n].callback(close_process, p)
        if kind == "go":
            left, right = self.ports[n]
            send(p, {"Wiring": {"Node": n, "Left": [left], "Right": [right]}, "Restart": restart})
            registration = receive(p)
            check(registration["PID"] == p.pid, "Go process registration")
            pair = registration["Public"]
        else:
            pair = receive(p)
        check(type(pair) is list and len(pair) == 2 and all(
            type(k) is str and len(k) == 64 and bytes.fromhex(k).hex() == k
            and k != "0"*64 for k in pair), "invalid registration")
        return p, pair

    def __enter__(self):
        check(not self.children, "cannot reuse workers")
        with ExitStack() as stack:
            previous = signal.signal(signal.SIGALRM, expired)
            stack.callback(signal.signal, signal.SIGALRM, previous)
            signal.alarm(120)
            stack.callback(signal.alarm, 0)
            for n in self.kinds:
                self.folders[n] = stack.enter_context(tempfile.TemporaryDirectory())
                # Close each generation before its own directory is removed.
                self.cleanup[n] = stack.enter_context(ExitStack())
                self.children[n], self.public[n] = self._launch(n, restart=False)
            check(len({k for pair in self.public.values() for k in pair}) == 2*len(self.ports), "repeated public key")
            self.stack = stack.pop_all()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stack.close()
        if exc_type is None:
            check(self.finished, "missing clean shutdown")

    def boot(self, roster):
        check(not self.ready and len(roster) == 42 and
              all(list(roster[n-1]) == self.public[n] for n in self.ports), "unexpected roster or restart")
        self.checkpoint = view(roster).packet.checkpoint.encode().hex()
        for n in self.ports:
            event = dict(node=n, op="boot", peer=0, us=0, frame="")
            check(self._event(event, roster, self.checkpoint) is None, "unexpected boot output")

    def resume(self, node, us, roster):
        """Restore the stopped router once, using its own previous working directory."""
        check(not self.finished and not self.restart_started and type(node) is int and self.stopped == {node}
              and type(us) is int and us >= self.times[node], "unexpected resume")
        check(view(roster).packet.checkpoint.encode().hex() == self.checkpoint
              and roster[node-1] == self.public[node], "changed roster or checkpoint")
        old = self.children[node]
        check(old.returncode == -signal.SIGKILL and old.stdin.closed and old.stdout.closed,
              "previous generation still open")
        self.restart_started = True
        child, pair = self._launch(node, restart=True)
        check(child.pid != old.pid and pair == self.public[node], "unexpected replacement registration")
        self.children[node] = child
        event = dict(node=node, op="boot", peer=0, us=us, frame="")
        check(self._event(event, roster, self.checkpoint) is None and not self.ready[node]
              and self.controls[-1][5] == sorted(self.ports[node]), "unexpected recovery boot")
        self.stopped.remove(node)
        self.resumed.add(node)

    def call(self, node, us, peer, raw=None):
        check(not self.finished and node in self.ready and node not in self.stopped
              and peer in self.ports[node]
              and type(us) is int and us >= self.times[node], "invalid transit event")
        check(raw is None or isinstance(raw, bytes) and 14 <= len(raw) <= 1514, "Ethernet length")
        return self._event(dict(node=node, op="hello" if raw is None else "rx", peer=peer,
                                us=us, frame="" if raw is None else raw.hex()))

    def _event(self, event, roster=None, checkpoint=None):
        n = event["node"]
        p = self.children[n]
        if self.kinds[n] == "go":
            send(p, {"Event": event, "Roster": roster})
            message = receive(p)
            reply, idle = message["Result"], message["Idle"]
        else:
            send(p, dict(event=event, roster=roster, checkpoint=checkpoint) if roster is not None else event)
            message = receive(p)
            reply, idle = message["reply"], message["idle"]
        sample = validate(event, reply)
        check(type(idle) is bool and reply["Disposition"] == reply["Code"] == "", "unexpected decision")
        self.times[n] = event["us"]
        self.ready[n], self.idle[n] = reply["Ready"], idle
        self.controls.append(sample + [self.ready[n] and idle])
        if reply["Frames"]:
            frame, = reply["Frames"]
            return frame["Peer"], bytes.fromhex(frame["Frame"])
        return None

    def stop(self, node):
        """End only a child owned by this controller after its last complete event."""
        check(not self.stopped and not self.restart_started and not self.finished
              and self.ready[node] and self.idle[node],
              "unexpected stop")
        p = self.children[node]
        check(p.poll() is None, "premature router exit")
        p.kill()
        check(p.wait(timeout=5) == -signal.SIGKILL and p.stdout.read(1) == b"", "router not reaped")
        # Drain the child callback now. The reusable stack remains enrolled
        # in the outer ExitStack for a replacement, including a failed boot.
        self.cleanup[node].close()
        self.stopped.add(node)

    def finish(self):
        check(not self.finished and all(self.ready.get(n) and self.idle[n] for n in self.ports),
              "unfinished transit router")
        for n, p in self.children.items():
            if n in self.stopped:
                continue
            check(p.poll() is None, "premature router exit")
            p.stdin.close()
            expected = b"PASS\n" if self.kinds[n] == "go" else b""
            check(p.stdout.read(len(expected) + 1) == expected and p.wait(timeout=5) == 0,
                  "unclean router exit")
        self.finished = True
        return len(self.children) - len(self.stopped)
