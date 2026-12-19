"""Exec one unprivileged Go child under the existing ROUTE watchdog."""
import os
from pathlib import Path
import signal
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ethernet import CASES, Router, fixture, ingress, main
from profile8 import PEER_LINKS, canonical, check, view

BINARY = "/opt/lab/bin/nine"


class GoChild:
    schema, domain, failures = Router.schema, Router.domain, Router.failures

    def __init__(self, n, keys, ports, config, journal):
        check(n in (7, 13) and tuple(ports) == PEER_LINKS[n], "wrong Go placement")
        self.n, self.keys, self.ports, self.config = n, keys, ports, config
        self.point = view(config["roster"]).packet.checkpoint
        self.journal = journal

    def run_generation(self, generation):
        c = self.config
        local = Path(f"/tmp/nine-{self.n}")
        if generation == 0:
            local.mkdir(mode=0o700)
            self.journal.checkpoint(self.point)
            # Same private lab record as the Go process exercise. Neither
            # this record nor the journal is part of the output allowlist.
            with (local/"local.bin").open("xb") as file:
                file.write(b"".join(k.private_bytes_raw() for k in self.keys)+self.point.encode())
        else:
            # node6.child checked the saved journal before calling us.
            check(generation == 1 and c["restart"] and local.is_dir(), "unexpected re-entry")
        self.journal.close()
        os.chdir(local)
        start = dict(Node=self.n, Generation=generation, Restart=c["restart"],
                     Roster=c["roster"], Origin=c["origin"],
                     FDs=[port.fileno() for port in self.ports.values()])
        descriptor = os.environ.get("IPVX_LAB_DELAY")
        if descriptor:
            peer, kind, phase = descriptor.split(",")
            start.update(Sender=int(peer), Kind=int(kind), Phase=phase)
        # Each generation uses a new public bootstrap file. Go reads
        # only this file, its saved private record and its own ports.
        with Path(f"start-{generation}.json").open("xb") as file:
            file.write(canonical(start))
        os.replace(f"start-{generation}.json", "start.json")
        for port in self.ports.values():
            port.set_inheritable(True)
        with open(os.devnull, "r+b", buffering=0) as null:
            os.dup2(null.fileno(), 0)
            os.dup2(null.fileno(), 1)
        os.execve(BINARY, [BINARY, "-test.run=^TestRouteNineEthernetChild$"],
                  {"IPVX_ROUTE_NINE_ETHERNET": "1", "GOMAXPROCS": "2"})


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in CASES:
        from supervisor6 import Exercise, run, timeout
        node = int(sys.argv[2])
        check(node in (7, 13), "expected Go assignment")

        def setup(case, n):
            env = ingress(case, n)
            if n == node:
                env["IPVX_GO_ACTOR"] = "1"
            return env

        signal.signal(signal.SIGTERM, timeout)
        run(sys.argv[1], Exercise("ROUTE-009", HERE/"mixed_ethernet.py", CASES, setup))
    else:
        main(GoChild if os.environ.get("IPVX_GO_ACTOR") == "1"
             else fixture(os.environ.get("IPVX_LAB_DELAY")))
