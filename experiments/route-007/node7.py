"""Resume discovery on every missing port while preserving BCP admission rules."""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile7 import FAIL, REOPEN, REPORT_DOMAIN, check, initiates
from node6 import Router as InitialRouter, main
from bcp.wire import Reject


class Router(InitialRouter):
    schema = "ROUTE-007/node/1"
    domain = REPORT_DOMAIN
    failures = FAIL

    def boot(self, generation):
        # Recovery is based on the saved identity checkpoint. The case name
        # and the peer's fault status are never supplied to a routing child.
        saved = self.core.journal.db.execute(
            "SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        self.recovering = saved is not None
        check(not self.recovering or saved == (self.point.encode(),), "checkpoint mismatch")
        check(self.recovering == bool(generation), "unexpected local generation")
        super().boot(generation)

    def discover(self, peer):
        return self.recovering or super().discover(peer)

    def first_probe(self):
        if not self.recovering:
            return super().first_probe()
        # The lab deliberately lets HELLOs cross. Queue all ingress until
        # our local batch is due. No remote-start signal or barrier is used.
        due = self.started+REOPEN
        while (t := self.us()) < due:
            time.sleep((due-t)/1e6)
        return due

    def tx(self, peer, frame):
        if (frame.kind == 2 and self.recovering and peer not in self.sessions
                and initiates(self.n, peer)):
            # Core has authenticated the HELLO. Keep the preferred local
            # attempt and do not commit a second, opposed challenge.
            _, op, sender, h = self.log["events"][-1]
            check(op == "rx" and peer == sender, "unbound crossing")
            self.event(self.us(), "prefer", peer, h)
            return
        super().tx(peer, frame)

    def export(self, suffix=None, received_hash=None):
        if suffix is not None and set(self.sessions) != set(self.ports):
            self.event(self.us(), "hold", suffix.fields["path"][0], received_hash)
            return
        super().export(suffix, received_hash)

    def rx(self, peer):
        try:
            super().rx(peer)
        except Reject as err:
            _, op, sender, h = self.log["events"][-1]
            if not (self.recovering and op == "rx" and sender == peer and
                    peer not in self.sessions and err.code == "AUTH_FAILED"):
                raise
            # Nothing enters the cache or gets forwarded. The offline checks
            # additionally require the original, previously admitted session.
            self.event(self.us(), "reject", peer, h, err.code)


if __name__ == "__main__":
    main(Router)
