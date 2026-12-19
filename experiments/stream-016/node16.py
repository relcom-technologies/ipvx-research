"""One private-pipe process per alternate participant with a local release barrier."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from local16 import Local, sign_event
import node15
from node15 import OLD, NEW, sign, check, read, send, Participant


class Refused(Exception):
    """Authenticated input stopped by the local revision gate."""


class Guard(Participant):
    def admit(self, raw, path):
        incoming = super().admit(raw, path)
        if self.pause:
            self.barrier(raw, None, OLD)
        return incoming

    def barrier(self, frame, candidate, limit):
        check(self.report is None and self.index in (3, 4), "unexpected barrier")
        started = self.check(limit)
        item = dict(node=self.local, at=started, input=sha256(frame).hexdigest(),
                    candidate=sha256(candidate).hexdigest() if candidate else None)
        send(ready=sign_event(self.key, self.base, event="hold", **item))
        data = read()
        check(data.keys() == {"projection"}, "expected one local snapshot")
        raw = bytes.fromhex(data["projection"])
        observed = self.now(limit)
        result, allowed = self.policy.observe(raw, observed)
        at = self.now(limit)
        self.report = sign_event(self.key, self.base, event="decision", node=self.local,
                                 input=item["input"], projection=sha256(raw).hexdigest(),
                                 observed=observed, at=at, revision=self.policy.gate.revision,
                                 decision=result, rights=allowed)
        if result != "RELEASE":
            raise Refused
        self.check(limit)

    def transfer(self, relay, direction, raw):
        check(relay is not None and type(direction) is int and direction in (0, 1)
              and self.granted is not None, "unexpected retry")
        result, allowed = self.policy.decide(self.now(NEW))
        if result != "RELEASE":
            check(not self.pause and self.report is not None, "unexpected refusal")
            return dict(refused=sign_event(self.key, self.base, event="again", node=self.local,
                                           at=self.now(NEW), input=sha256(raw).hexdigest(),
                                           revision=self.policy.gate.revision, decision=result,
                                           rights=allowed))
        candidate = relay.frame(direction, self.check(NEW), raw)
        if self.pause:
            self.barrier(raw, candidate, NEW)
        check(relay.current(self.check(NEW)), "relay closed before output")
        return dict(frame=candidate.hex())


def run(stack):
    config = read(250_000)
    n = config["node"]
    base = bytes.fromhex(config.pop("base"))
    core, pin, seq = node15.restore(config, stack)
    gate = Local(core, pin, base)
    ports = tuple(map(int, sys.argv[2:]))
    check(len(ports) == (2 if n < 3 else 0), "worker scope")
    relay = None if ports else node15.route_relay(Path(sys.argv[1]), pin, n, stack)
    send(ready=n)
    check(read() == {"start": True}, "start barrier")
    origin = time.monotonic_ns()//1000

    def now():
        return time.monotonic_ns()//1000-origin

    def commit(at):
        nonlocal receipt
        if relay is None:
            receipt = node15.grant_file(*ports)
        else:
            relay.grant(at, NEW)
            check(relay.current(now()), "relay refused")

    agent = Guard(core, sign(n), pin, seq, now, commit)
    agent.base, agent.policy, agent.report = base, gate, None
    send(origin=origin)
    while True:
        task = read()
        if task == {"stop": True}:
            send(stopped=sign_event(agent.key, base, node=n, event="stop", at=now(),
                                    revision=gate.gate.revision, projection=sha256(gate.raw).hexdigest(),
                                    grant=agent.granted, held=agent.report is not None))
            return
        agent.pause = task.pop("hold", False)
        check(type(agent.pause) is bool and (not agent.pause or relay is not None), "invalid hold")
        try:
            if task.keys() == {"renew"}:
                receipt = None
                raw = task["renew"]
                out, local, grant = agent.step(None if raw is None else bytes.fromhex(raw))
                result = dict(output=out.hex() if out else None, at=local, grant=grant, receipt=receipt)
            else:
                check(task.keys() == {"direction", "frame"}, "unexpected command")
                result = agent.transfer(relay, task["direction"], bytes.fromhex(task["frame"]))
        except Refused:
            check(agent.pause and agent.report is not None, "unrecorded refusal")
            result = {}
        if agent.pause:
            result["decision"] = agent.report
        send(**result)


if __name__ == "__main__":
    with ExitStack() as stack:
        run(stack)
