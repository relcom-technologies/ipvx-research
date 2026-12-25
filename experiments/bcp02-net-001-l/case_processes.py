"""Run the base cases in separate node processes beside two running captures.

This is the start_case, case_finished and stop_case part of a Stand. It plays
the pinned F scripts like F's controller, but never blocks the coordinator,
which must keep renewing the state. Starting a child in its namespace, giving
it its folder and auditing it belongs to the caller through launch and audit.
"""
from io import BytesIO
import json
import os
from pathlib import Path
import selectors
import subprocess
import time

from base_cases import portable
from review import need
from runners.bcp02.common import NODES, private_json
from runners.bcp02.pcap import frames
from runners.bcp02.scenarios import SCRIPTS, observed
from runners.bcp02.verifier import events, tables

LINKS = dict(L1=("A", "a0"), L2=("B", "b0"))
STOP_SECONDS = 5
FATAL = ("FAIL_ISOLATION", "CHILD_ERROR", "ABORTED")


class CaseProcesses:
    """state holds the public values of the run; spools and publications are read-only descriptors per role."""

    def __init__(self, directory, *, run_id, state, spools, publications, keys, launch, monotonic, audit=lambda child: None):
        self.directory, self.state = Path(directory), dict(state, run_id=run_id)
        self.spools, self.publications, self.keys = spools, publications, keys
        self.launch, self.monotonic, self.audit = launch, monotonic, audit
        self.children, self.fault, self._configs = {}, None, 0
        self.selector = selectors.DefaultSelector()
        self._reset(None)
        for name in ("cases", "captures", "configs"):
            (self.directory / name).mkdir(mode=0o711)
        self.offsets = {}

    def _reset(self, case):
        self.case, self.events, self.acked = case, [], set()
        self.relay_stopped, self.done, self._script = None, False, None

    # Children

    def spawn(self, name, folder, config, fds=()):
        folder.mkdir(mode=0o700, exist_ok=True)
        self._configs += 1
        path = self.directory / "configs" / f"{self._configs}.json"
        with open(folder / f"stderr-{self._configs}.log", "xb") as stderr:
            process = self.launch(name, path, dict(config), folder, fds, stderr)
        os.set_blocking(process.stdout.fileno(), False)
        child = dict(name=name, process=process, config=config, buffer=b"", ready=None, mark=None, stopping=False)
        self.children[name] = child
        self.selector.register(process.stdout, selectors.EVENT_READ, child)
        return child

    def open_captures(self):
        """Before any node starts. The links must still be down on a real stand."""
        for link, (_, port) in LINKS.items():
            self.spawn(link, self.directory / "captures" / link, dict(role="capture", ports=[port]))
            self.offsets[link] = 24
        self._wait(lambda: all(self.children[link]["ready"] is not None for link in LINKS))

    def _open(self, role, *, defer=False):
        self.spawn(role, self.directory / "cases" / self.case / role,
                   dict(self.state, role=role, case=self.case, ports=list(NODES[role][1]), key=str(self.keys[role]),
                        defer=defer, spool=self.spools[role], publication=self.publications[role]),
                   (self.spools[role], self.publications[role]))

    def write(self, child, line):
        child["process"].stdin.write(line.encode() + b"\n")
        child["process"].stdin.flush()

    def receive(self, child, event):
        decision = event["decision"]
        if decision in FATAL:
            self.fault = self.fault or f"{child['name']} {decision}"
        if decision == "READY":
            self.audit(child)
            child["ready"] = event["monotonic"]
        elif decision == "MARK":
            child["mark"] = event
        if child["name"] in NODES:
            if decision == "BARRIER_ACK":
                self.acked.add((child["name"], event["stage"]))
            self.events.append(event)

    def pump(self, timeout=0):
        for selected, _ in self.selector.select(timeout):
            child = selected.data
            data = os.read(selected.fileobj.fileno(), 1 << 20)
            if not data:
                self.selector.unregister(selected.fileobj)
                continue
            *lines, child["buffer"] = (child["buffer"] + data).split(b"\n")
            need(len(child["buffer"]) < 4096, "oversized child event")
            for line in lines:
                self.receive(child, json.loads(line))

    def _wait(self, condition, seconds=STOP_SECONDS):
        end = time.monotonic() + seconds
        while not condition():
            need(time.monotonic() < end, "child deadline")
            self.pump(0.02)
            self._check()

    def _check(self):
        need(self.fault is None, self.fault)
        for child in self.children.values():
            need(child["stopping"] or child["process"].poll() is None, child["name"] + " exited")

    def _stop(self, name):
        """At most five seconds, then kill. A child that did not end by itself is a failure."""
        child = self.children[name]
        child["stopping"] = True
        process = child["process"]
        try:
            if process.poll() is None:
                self.write(child, "STOP" if name in LINKS else self.case + ":STOP")
                process.wait(STOP_SECONDS)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(STOP_SECONDS)
            while process.stdout in (key.fileobj for key in self.selector.get_map().values()):
                self.pump(STOP_SECONDS)
            process.stdout.close()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            del self.children[name]
        need(process.returncode == 0, name + " failed")

    # One case

    def start(self, case):
        need(self.case is None and set(self.children) == set(LINKS), "captures must run and no case may")
        self._reset(case)
        (self.directory / "cases" / case).mkdir(mode=0o711)
        for role in NODES:
            self._open(role)
        self._script = self._play(SCRIPTS[case])

    def finished(self):
        self.step()
        return self.done

    def step(self):
        """Take what the children said and move the script on. Never waits, except for a stopping node."""
        self.pump()
        self._check()
        if self._script is not None and not self.done:
            self.done = next(self._script, True) is True

    def _send(self, roles, stage):
        for role in roles:
            self.acked.discard((role, stage))
            self.write(self.children[role], self.case + ":" + stage)
        while not all((role, stage) in self.acked for role in roles):
            yield

    def _play(self, script):
        """The steps of F's controller. A yield returns to the caller."""
        def until(condition, cursor=0):
            while not observed(self.events[cursor:], condition):
                yield

        def ready(*roles):
            while not all(self.children[role]["ready"] is not None for role in roles):
                yield

        yield from ready(*NODES)
        yield from self._send(NODES, "START")
        yield from until("ROUTES")
        cursor = 0
        for target, stage in script:
            if target == "WAIT":
                yield from until(stage, cursor if stage == "N09-route" else 0)
            elif target == "STOP":
                self._stop(stage)
                if stage == "R":
                    self.relay_stopped = self.monotonic()
            elif target == "RESTART":
                self._open(stage, defer=True)
                yield from ready(stage)
                yield from self._send([stage], "START")
            elif target != "BARRIER":
                if stage == "HANDSHAKE":
                    cursor = len(self.events)
                yield from self._send([target], stage)
            yield
        end = self.monotonic() + 0.3  # drain late ACCEPTED and ERROR frames, as F does
        while self.monotonic() < end:
            yield

    def stop(self):
        """Stop every node, then cut the captures. The folders keep the originals."""
        case, first = self.case, None
        for role in [name for name in self.children if name in NODES]:
            try:
                self._stop(role)
            except Exception as err:
                first = first or err
        relay_stopped = self.relay_stopped
        self._reset(None)
        if first is not None:
            raise first
        folder, seen, journals = self.directory / "cases" / case, [], {}
        for role in NODES:
            path = folder / role / "events.jsonl"
            seen += events(path) if path.exists() else []
            path = folder / role / "core.sqlite"
            journals[role] = portable(tables(path)) if path.exists() else {}
        return seen, journals, relay_stopped, {link: self._cut(link) for link in LINKS}

    def _cut(self, link):
        """Frames since the previous cut, with the kernel's own count for the same interval."""
        child = self.children[link]
        child["mark"] = None
        self.write(child, "MARK")
        end = time.monotonic() + STOP_SECONDS
        while child["mark"] is None:
            need(time.monotonic() < end and child["process"].poll() is None, link + " capture did not answer")
            self.pump(0.02)
        mark, start = child["mark"], self.offsets[link]
        with open(self.directory / "captures" / link / "capture.pcap", "rb") as file:
            head = file.read(24)
            file.seek(start)
            part = file.read(mark["bytes"] - start)
        self.offsets[link] = mark["bytes"]
        return dict(ready=child["ready"], packets=mark["packets"], drops=mark["drops"], unfiltered=mark["unfiltered"],
                    frames=[[at, raw.hex()] for at, raw in frames(BytesIO(head + part))])

    def quiet_frames(self):
        """Every frame on both links since the last cut. Only between cases, when no node is running."""
        need(self.case is None and set(self.children) == set(LINKS), "nodes are running")
        self.pump()
        self._check()
        cuts = [self._cut(link) for link in LINKS]
        need(not any(cut["drops"] for cut in cuts), "capture drops")
        return sum(len(cut["frames"]) for cut in cuts)

    def close(self):
        for name in list(self.children):
            try:
                self._stop(name)
            except Exception:
                pass
        self.selector.close()


def popen(argv, path, config, folder, fds, stderr):
    """Write the config, then start one child that inherits only the named descriptors."""
    private_json(path, config)
    return subprocess.Popen([*argv, str(path)], cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=stderr, pass_fds=fds,
                            env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
