"""BOOTSTRAP-002. Run only inside the disconnected STACK-002 fixture."""
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from link_record import HERE, PEERS, PROFILE, Invitation, encode
from boot_links import audit_links, boot_links, channel, counters, device, receive
from links import check, isolated_links
from network import A, B
from ethernet import EthernetLab
from exercise import Lab


class NativeLab(EthernetLab):
    program = HERE/"boot_actor.py"

    def __init__(self, data, boot, stack):
        super().__init__(data, stack)
        self.control = {n:stack.enter_context(channel(n, True)) for n in PEERS}
        self.taps_boot = {(n,reply):stack.enter_context(channel(n, reply))
                          for n in PEERS for reply in (False,True)}
        self.boot = stack.enter_context(boot.open("xb"))
        self.boot.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.frames_boot, self.bytes_boot = Counter(), Counter()
        self.start_boot = counters()
        self.pins = {}

    def extra_args(self, n, ports):
        return [ports.enter_context(channel(n)).fileno()]

    def observe(self, n, raw, reply=False):
        if not reply:
            check(self.control[n].send(raw) == len(raw), "short bootstrap write")
        seen = receive(self.taps_boot[n,reply], n, reply)
        check(seen == raw, "bootstrap tap")
        stamp = divmod(time.time_ns()//1000, 1_000_000)
        self.boot.write(pack("<IIII", *stamp, len(raw), len(raw))+seen)
        self.frames_boot[n,reply] += 1
        self.bytes_boot[n,reply] += len(raw)

    def ask(self, n, op, **kwargs):
        if op == "public":
            # Simulate local operator approval of a fixed slot. Only the
            # expected fingerprint crosses the trusted provisioning channel.
            check(str(n) not in self.pins, "second enrollment")
            pin = self.pins[str(n)] = Lab.ask(self, n, "pin")
            invitation = Invitation(n, bytes.fromhex(pin))
            self.observe(n, invitation.request)
            length = Lab.ask(self, n, "enroll")
            raw = receive(self.control[n], n, True)
            check(len(raw) == length, "registration length")
            self.observe(n, raw, True)
            return invitation.consume(raw)
        if op == "install":
            label = "initial" if "keys" in kwargs else "withdrawal"
            pins = {}
            if label == "initial":
                pins = dict(pins=kwargs["keys"])
                check(self.trust.setdefault("witnesses", kwargs["keys"]) == kwargs["keys"], "test pins")
            bundle = kwargs["bundle"]
            check(self.trust.setdefault(label, bundle) == bundle, "different state")
            self.observe(n, encode(n, bundle))
            return Lab.ask(self, n, "update", **pins)
        return super().ask(n, op, **kwargs)

    def check_boot(self, path, *, expected=15):
        audit_links()
        self.boot.flush()
        delta = counters()
        for n in PEERS:
            for issuer in (False, True):
                dev = device(n, issuer)
                values = [v-u for v,u in zip(delta[dev], self.start_boot[dev], strict=True)]
                check(values == [self.frames_boot[n,not issuer], self.bytes_boot[n,not issuer],
                                 self.frames_boot[n,issuer], self.bytes_boot[n,issuer], 0, 0],
                      "bootstrap counters")
                delta[dev] = values
        check(sum(self.frames_boot.values()) == expected, "missing bootstrap frames")
        return dict(frames=expected, octets=sum(self.bytes_boot.values()), counters=delta, pins=self.pins,
                    sha256=sha256(path.read_bytes()).hexdigest())


def run(src):
    boot, data = Path("/tmp/boot.pcap"), Path("/tmp/transfer.pcap")
    with isolated_links(), boot_links(), ExitStack() as stack, NativeLab(data, boot, stack) as lab:
        lab.fault = True
        report = lab.exercise(src, 8193, False)
        report.update(lab.verify(data))
        report["bootstrap"] = lab.check_boot(boot)
    report.update(scope="isolated Linux veth, synthetic witnesses and clock, local device pins",
                  profile=PROFILE.hex(), links_removed=True)
    return report


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in ("A","B"), "choose A or B")
    print(json.dumps(run(A if sys.argv[1] == "A" else B), indent=2))
