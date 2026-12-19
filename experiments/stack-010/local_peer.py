"""STACK-010. A locally provisioned sender, receiver or relay."""
from pathlib import Path
import socket
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("bootstrap-003", "stack-009")]
from local_pins import parse
from timed_peer import TimedPeer, check, main
from bootstrap import Pins, digest
from link_record import keys


class LocalPeer(TimedPeer):
    pinned = False
    local = None

    def initial_pins(self, kwargs):
        check(self.local is not None and not kwargs, "local pins required")
        p = self.local
        return Pins(p.profile, 0, p.start, p.witnesses)

    def install(self, bundle):
        rows = bundle["registry"]["registrations"]
        check(tuple(digest(keys(row)) for row in rows) == self.local.devices, "device roster")
        return super().install(bundle)

    def run(self, op, ms, **kwargs):
        if op == "pin":
            check(not self.pinned, "duplicate fingerprint request")
            self.pinned = True
        elif op == "provision":
            check(ms == 0 and self.pinned and not self.enrolled and self.local is None
                  and set(kwargs) == {"local"}, "provisioning order")
            raw = kwargs["local"]
            check(type(raw) is str and len(raw) == 624, "provisioning length")
            p = parse(bytes.fromhex(raw))
            check(p.devices[self.n-1] == digest(keys(self.public())), "local device")
            self.local = p
            self.expected_profile, self.namespace = p.profile, p.namespace
            return p.profile.hex()
        else:
            check(self.local is not None, "missing local configuration")
        return super().run(op, ms, **kwargs)


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: LocalPeer(n, root, ports, control))
