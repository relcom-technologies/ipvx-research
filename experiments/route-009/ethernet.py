"""Receiver-side delay fixture for the isolated ROUTE-009 Ethernet lab."""
import os
from pathlib import Path
import signal
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from node9 import Router, SupersededAttempt, main
from profile8 import FAIL, HALT, check, elapsed
from bcp.wire import digest

KINDS = {"challenge": 2, "confirm": 3}
CASES = {f"{mode}-{name}-{phase}": FAIL[mode] for mode in ("single", "passive", "cross")
         for name in KINDS for phase in ("pending", "installed")}


def parameters(case):
    check(case in CASES, "bad Ethernet case")
    mode, name, phase = case.split("-")
    initiator = 13 if mode == "passive" else 7
    receiver = initiator if name == "challenge" else 20-initiator
    return mode, KINDS[name], phase, receiver, 20-receiver


def ingress(case, n):
    _, kind, phase, receiver, peer = parameters(case)
    if n != receiver:
        return {}
    return {"IPVX_LAB_DELAY": f"{peer},{kind},{phase}"}


def snapshot(router):
    return (router.core.attempts._slots.copy(), router.core._sessions.copy(),
            router.sessions.copy(), router.provisional.copy(), router.ready(),
            tuple(router.needs_probe(n) for n in router.ports))


class Deferred(Exception):
    """The shim already recorded the physical rx and kept the bytes."""


def fixture(descriptor):
    if not descriptor:
        return Router
    sender, code, phase = descriptor.split(",")
    sender, kind = int(sender), int(code)
    check(sender in (7, 13) and kind in (2, 3) and phase in ("pending", "installed"),
          "unexpected delay descriptor")

    class Delayed(Router):
        held = None
        done = False
        direct_received = False

        def receive_from(self, peer, raw, **clock):
            if (not self.done and self.held is None and self.n == 20-sender and
                    peer == sender and self.us() >= HALT and raw[20] == kind):
                self.held = raw
                self.event(self.us(), "defer", peer, digest(raw).hex())
                raise Deferred
            result = super().receive_from(peer, raw, **clock)
            if (peer == sender and result.action == "CACHE_ROUTE" and
                    result.frame.fields["path"] == (peer,)):
                self.direct_received = True
            return result

        def present(self):
            raw = self.held
            key = digest(raw).hex()
            before = snapshot(self)
            at = self.us()
            self.event(at, "resume", sender, key)
            try:
                super().receive_from(sender, raw, **elapsed(at))
            except SupersededAttempt:
                self.event(self.us(), "superseded", sender, key)
            else:
                raise ValueError("late reply admitted")
            check(snapshot(self) == before, "late reply changed live link state")
            self.done, self.held = True, None

        def tx(self, peer, frame):
            super().tx(peer, frame)
            if peer != sender or self.held is None:
                return
            if phase == "pending" and frame.kind == kind-1:
                self.present()
            elif (phase == "installed" and kind == 3 and frame.kind == 4 and
                  frame.fields["path"] == (self.n,)):
                self.present()

        def rx(self, peer):
            self.direct_received = False
            try:
                super().rx(peer)
            except Deferred:
                return
            if self.held is not None and phase == "installed" and kind == 2 and self.direct_received:
                self.present()

    return Delayed


if __name__ == "__main__":
    if len(sys.argv) == 2:
        from supervisor6 import Exercise, run, timeout
        check(sys.argv[1] in CASES, "expected trial mode")
        signal.signal(signal.SIGTERM, timeout)
        run(sys.argv[1], Exercise("ROUTE-009", HERE/"ethernet.py", CASES, ingress))
    else:
        main(fixture(os.environ.get("IPVX_LAB_DELAY")))
