"""Run the base cases on real veth links in a disposable Linux container. No BCP evidence.

The registry state, the finalized blocks and the order before the first case come from
the local model. The Node.js checks of that order are recorded beforehand by --record and
repeated by --replay, so the container needs neither Node.js nor a network. From the
first case on everything is real: clock, processes, users, namespaces, veth, sockets.
The run stops before N07b, because the trial has no call to send.

As a program with one path this file is a child: stand_node.main() with a shifted clock.
"""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT), str(HERE)]

FALLBACK = {"tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "sit0", "ip6tnl0", "ip6gre0"}


def child(path):
    """The model's blocks have their own dates. Shift both clocks; everything else is stand_node.main()."""
    shift, real = json.loads(Path(path).read_bytes())["shift"], time.monotonic
    time.monotonic = lambda: real() + shift["monotonic"]
    time.time = lambda: time.monotonic() + shift["epoch"]
    import stand_node
    stand_node.main(path)


class PermitKey:
    """A public test key. A new one per process would change every recorded input."""

    @staticmethod
    def generate():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey.from_private_bytes(sha256(b"NET-001-L offline trial").digest())


class Answers:
    """Every subprocess.run of the model order, by command and input."""

    def __init__(self, path, *, record):
        self.path, self.record, self.run = path, record, subprocess.run
        self.rows = {} if record else json.loads(path.read_bytes())

    def __call__(self, command, **options):
        if command[0] != "node":
            return self.run(command, **options)
        words = [word.replace(str(ROOT), "ROOT") for word in command]
        key = sha256(json.dumps(words).encode() + b"\0" + (options.get("input") or b"")).hexdigest()
        if key not in self.rows:
            if not self.record:
                raise RuntimeError("this Node.js check was not recorded")
            self.rows[key] = base64.b64encode(self.run(command, **options).stdout).decode()
        return subprocess.CompletedProcess(command, 0, base64.b64decode(self.rows[key]), b"")

    def save(self):
        self.path.write_text(json.dumps(self.rows))


def trial(answers, *, linux):
    import test_case_processes as local
    import test_coordinator as whole
    from base_cases import BASE
    from publication_budget import Fixture, SECOND
    from runners.bcp02.stand import NS

    simulated = whole.Model.sleep  # whole.Model is replaced below

    class Clock(Fixture):
        """Simulated until the first case, then the real clock with a fixed shift."""
        started = None

        @property
        def tick(self):
            return self.ns if self.started is None else self.ns + time.monotonic_ns() - self.started

        @tick.setter
        def tick(self, value):
            if self.started is None:
                self.ns = value

        def monotonic(self):
            return self.tick / SECOND

    class Model(local.ProcessModel):
        def open_cases(self, run, *, run_id, **clocks):
            from linux_stand import LinuxCases
            from runners.bcp02.stand import execute
            self.hidden = set()

            def visible(command):
                """The Docker kernel adds inactive tunnel devices to every namespace. F's audit refuses them."""
                text = execute(command)
                if "-j" not in command or command[-1] != "show" or "route" in command:
                    return text
                links = json.loads(text)
                for link in links:
                    if link.get("ifname") in FALLBACK:
                        if "UP" in link["flags"] or link.get("addr_info"):
                            raise RuntimeError("active tunnel")
                        self.hidden.add(link["ifname"])
                return json.dumps([link for link in links if link.get("ifname") not in FALLBACK])

            state = local.model_options(self.folder, run.selection, run.binding, self.lab.sender.public, run.not_after)
            state["state"]["shift"] = {}
            os.chmod(self.folder, 0o711)
            cases = LinuxCases(self.folder, run_id=run_id, spools=self.spools, monotonic=self.monotonic,
                               publications={role: port.publication for role, port in self.lab.ports.items()},
                               program=(sys.executable, "-I", "-B", str(HERE / "linux_trial.py")),
                               execute=visible, **state)
            launch = cases.launch

            def shifted(name, path, config, *rest):
                config["shift"] = self.shift
                return launch(name, path, config, *rest)
            cases.launch = shifted
            self.case.addCleanup(cases.close)
            self.wrap(cases)
            return cases

        def open_links(self):
            """The end of the simulated time. The captures must listen before the first case is dated."""
            self.lab.started = time.monotonic_ns()
            self.shift = dict(monotonic=self.lab.ns/SECOND - self.lab.started/SECOND, epoch=self.lab.epoch)
            self.cases.open()

        def sleep(self, seconds):
            if self.lab is None or self.lab.started is None:
                return simulated(self, seconds)
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if self.playing:
                    self.cases.step()
                time.sleep(0.002)

        def case_finished(self):
            return self.cases.finished()

    class Foreign(Model):
        """One IPv4 frame sent by root on the first link while P01 plays."""

        def start_case(self, case):
            super().start_case(case)
            code = ("import socket; s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(('a0', 0)); "
                    "s.send(bytes(12) + bytes((8, 0)) + bytes(46))")
            subprocess.check_call(["ip", "netns", "exec", NS["A"], sys.executable, "-I", "-c", code], timeout=10)

    class Order(local.SeparateProcesses):
        def coordinator(self, stand):
            coordinator = super().coordinator(stand)
            if linux:
                case = coordinator._case

                def first(name):
                    coordinator._case = case
                    stand.open_links()
                    case(name)

                def end(stage):
                    """The next call depends on real dates, so its Node.js check cannot be recorded."""
                    coordinator.step = stage
                    raise whole.Fault(stage)
                coordinator._case, coordinator._change = first, end
            return coordinator

    class ForeignFrame(Order):
        def runTest(self):
            with local.patch.object(whole, "Model", Foreign), local.patch("publication_budget.Fixture", Clock):
                whole.CoordinatorRun.stopped(self, ValueError, sends=21, reports=1, step="P01",
                                             message="FAIL_ISOLATION")

    class Run(Order):
        def runTest(self):
            stand = Model if linux else local.ProcessModel
            fail = {} if linux else dict(start_case=1)
            started = time.monotonic()
            with local.patch.object(whole, "Model", stand), local.patch("publication_budget.Fixture", Clock):
                self.end = whole.CoordinatorRun.stopped(
                    self, whole.Fault, sends=21, reports=1, step="N07b" if linux else BASE[0],
                    setup=lambda stand: stand.fail.update(fail))
            if linux:
                self.report = dict(
                    seconds=round(time.monotonic() - started, 1), cases=self.end["cases"],
                    captures={case: {link: {k: c[k] for k in ("packets", "drops")} | dict(frames=len(c["frames"]))
                                     for link, c in self.record(case)["captures"].items()} for case in BASE},
                    processes=self.stand.cases.policies, hidden_interfaces=sorted(self.stand.hidden),
                    inventory={node: [link["ifname"] for link in row["links"]]
                               for node, row in self.stand.cases.inventory.items()})

    import unittest
    with local.patch("subprocess.run", answers), local.patch("test_decision.Ed25519PrivateKey", PermitKey):
        case = Run()
        tests = [case, ForeignFrame()] if linux else [case]
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(unittest.TestSuite(tests))
    return result.wasSuccessful(), getattr(case, "report", None)


def guard():
    """Only a container without a network, never a host or the stand."""
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
    if not (Path("/.dockerenv").is_file() and os.geteuid() == 0
            and [link["ifname"] for link in links if "UP" in link["flags"]] == ["lo"]):
        raise SystemExit("disposable container without a network required")


def policy():
    """Can this kernel enforce the pinned seccomp policy on this process architecture?"""
    from runners.bcp02.linux import isolate
    pid = os.fork()
    if pid == 0:
        try:
            print(json.dumps(isolate(60001)), file=sys.stderr, flush=True)
        except BaseException as err:
            print(type(err).__name__, err, file=sys.stderr, flush=True)
            os._exit(1)
        os._exit(0)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


def main():
    mode, path = sys.argv[1], Path(sys.argv[2])
    answers = Answers(path, record=mode == "--record")
    if mode == "--record":
        ok, _ = trial(answers, linux=False)
        answers.save()
        raise SystemExit(not ok)
    guard()
    report = dict(status="LINUX_TRIAL", machine=platform.machine(), kernel=platform.release(),
                  python=platform.python_version(), policy_exit=policy())
    if report["policy_exit"] == 0:
        ok, report["run"] = trial(answers, linux=True)
        report["outcome"] = "PASS" if ok else "FAIL"
    else:
        report["outcome"] = "BLOCKED_BY_PLATFORM"
    print(json.dumps(report, indent=2))
    raise SystemExit(report["outcome"] != "PASS")


if __name__ == "__main__":
    child(sys.argv[1]) if len(sys.argv) == 2 else main()
