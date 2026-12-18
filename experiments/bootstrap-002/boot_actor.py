"""Actors have two BCP links and one separate enrollment/checkpoint link."""
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from link_record import PROFILE, accept, digest, keys, respond
from actor import EthernetActor, main
from boot_links import device, receive
from bootstrap import Pins, Port
from links import TYPE, check
from network import A, B, LABELS, START


class Native(EthernetActor):
    update_limit = 4000

    def __init__(self, n, directory, ports, control):
        super().__init__(n, directory, ports)
        check(control.family == socket.AF_PACKET and control.type == socket.SOCK_RAW and
              control.getsockname()[:2] == (device(n), TYPE), "unbound bootstrap descriptor")
        self.control = control
        self.enrolled = False

    def run(self, op, ms, **kwargs):
        check(op not in ("public", "install"), "out-of-band registration or state")
        if op == "pin":
            check(ms == 0 and not kwargs and not self.enrolled, "pin ceremony")
            return digest(keys(self.public())).hex()
        if op == "enroll":
            check(ms == 0 and not kwargs and not self.enrolled, "enrollment")
            self.enrolled = True
            response = respond(self.n, receive(self.control, self.n), self.public(), self.key)
            check(self.control.send(response) == len(response), "short registration")
            return len(response)
        if op == "update":
            check(self.enrolled and type(ms) is int and self.ms <= ms <= self.update_limit, "time or phase")
            self.ms = ms
            if self.port is None:
                check(set(kwargs) == {"pins"}, "only offline pins")
                pins = Pins(PROFILE, 0, START, tuple(bytes.fromhex(k) for k in kwargs["pins"]))
                self.port = Port(self.path, pins, provision=True)
                self.compact = False
                other = {A:B, B:A}.get(self.n)
                self.name = None if other is None else LABELS[other].decode()
            else:
                check(not kwargs, "replacement pins")
            bundle = accept(self.port, self.n, receive(self.control, self.n),
                            now=self.clock()["now"], trusted=True)
            return self.install(bundle)
        return super().run(op, ms, **kwargs)


if __name__ == "__main__":
    # This descriptor is inherited from the controller. The base main drops
    # capabilities before actor construction, key creation and all traffic.
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: Native(n, root, ports, control))
