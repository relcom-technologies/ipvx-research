"""Require current-session return traffic before exporting on a recovered router."""
import os
from pathlib import Path
import secrets
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile8 import FAIL, HALT, PROFILE, REPORT_DOMAIN, check, elapsed, initiates
from node7 import Router as RestartingRouter, main
from bcp.wire import Reject
from runners.bcp02.routes import advertise


class Router(RestartingRouter):
    schema = "ROUTE-008/node/1"
    domain = REPORT_DOMAIN
    failures = FAIL

    def boot(self, generation):
        super().boot(generation)
        self.provisional = {}
        self.answered = set()

    def needs_probe(self, peer):
        if not self.recovering:
            return super().needs_probe(peer)
        return peer in self.provisional or (peer not in self.sessions and peer not in self.answered)

    def ready(self):
        return not self.provisional and super().ready()

    def tx(self, peer, frame):
        super().tx(peer, frame)
        if self.recovering:
            if frame.kind == 3:
                self.provisional[peer] = self.sessions[peer]
            elif frame.kind == 2 and not initiates(self.n, peer):
                # The preferred peer owns subsequent HELLO retries.
                self.answered.add(peer)

    def export(self, suffix=None, received_hash=None):
        if suffix is not None:
            f = suffix.fields
            peer = f["path"][0]
            # Called only after Core admitted the exact frame.
            if peer in self.provisional:
                check(self.provisional[peer] == self.sessions[peer] == f["session"],
                      "wrong provisional link")
                del self.provisional[peer]
            if len(f["path"]) == 1 and f["sequence"] == 1 and f["expires"]-f["issued"] == 2:
                return
            if not self.ready():
                self.event(self.us(), "hold", peer, received_hash)
                return
        super().export(suffix, received_hash)

    def rx(self, peer):
        old = self.sessions.get(peer)
        try:
            super().rx(peer)
        except Reject as err:
            _, op, sender, h = self.log["events"][-1]
            if not (err.code == "AUTH_FAILED" and op == "rx" and peer == sender and
                    peer in self.provisional):
                raise
            # Core rejected the frame. Offline replay must additionally
            # bind it to a valid ROUTE in this peer's pre-crash session.
            self.event(self.us(), "reject", peer, h, err.code)
            return
        current = self.sessions.get(peer)
        if old == current or not (self.recovering or old is not None):
            return
        if self.log["events"][-1][1] == "rx":
            # A received CONFIRM installed a replacement in Core. A local
            # CONFIRM transmission instead left us provisional above.
            self.provisional.pop(peer, None)
            now = elapsed(self.us())["now"]
            self.tx(peer, advertise(PROFILE, self.point, self.me, self.sign, current,
                                    self.next_sequence(peer), secrets.token_bytes(32), now, now+2))


def fixture(descriptor, router=Router):
    """Ingress-only test shim. No fault information is used by Router."""
    if not descriptor:
        return router
    sender, kind, count = map(int, descriptor.split(","))
    check(sender in (7, 13) and kind in (1, 2, 3, 4) and count in (1, 2), "bad test fault")

    class Ingress(router):
        remaining = count

        def omit_ingress(self, at, peer, raw):
            if (at >= HALT and self.n == 20-sender and peer == sender
                    and raw[20] == kind and self.remaining):
                self.remaining -= 1
                return True
            return False

    return Ingress


if __name__ == "__main__":
    main(fixture(os.environ.get("IPVX_LAB_OMIT")))
