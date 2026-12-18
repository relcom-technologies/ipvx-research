"""STACK-010. Local provisioning precedes any enrollment traffic."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("bootstrap-003", "stack-009")]
from local_pins import parse
from timed import Timed, A, B, R, S, check, run
from duplex import GO, boot_links, isolated_links
from exercise import Lab, Ed25519PrivateKey
from boot_links import receive
from link_record import Invitation, encode
from network import PEERS, EPOCH, registry, issue, digest
from links import PAIRS, check_no_ip

# Constant local labels make it possible to test separation by founding
# keys alone. Never infer the profile from the first incoming frame.
NUMBER = digest(b"STACK-010 network")
NAMESPACE = digest(b"STACK-010 registry")[:20]


def configuration(witnesses, devices):
    return b"IXP3"+NUMBER+NAMESPACE+b"".join(bytes.fromhex(k) for k in (*witnesses, *devices))


def save(name, value):
    with Path(name).open("xb") as f:
        f.write(value)


class Provisioned(Timed):
    program = HERE/"local_peer.py"

    def fingerprints(self):
        check(not self.pins, "provisioning repeated")
        self.pins = {str(n): Lab.ask(self, n, "pin") for n in PEERS}
        self.profiles = {}
        self.enrolled = set()

    def bind(self, witnesses, members, path):
        raw = configuration(witnesses, self.pins.values())
        p = parse(raw)
        save(path, raw)
        for n in members:
            check(n not in self.profiles, "repeated configuration")
            response = Lab.ask(self, n, "provision", local=raw.hex())
            check(response == p.profile.hex(), "provisioning agreement")
            self.profiles[n] = p
        return p, digest(raw).hex()

    def prepare(self, witnesses):
        self.fingerprints()
        p, self.local_hash = self.bind(witnesses, PEERS, "local.bin")
        self.profile, self.initial_anchor, self.namespace = p.profile, p.start, p.namespace

    def ask(self, n, op, **kwargs):
        if op == "public":
            check(n not in self.enrolled and len(self.profiles) == 4, "enrollment order")
            self.enrolled.add(n)
            invite = Invitation(n, self.profiles[n].devices[n-1], profile=self.profiles[n].profile)
            self.observe(n, invite.request)
            length = Lab.ask(self, n, "enroll")
            raw = receive(self.control[n], n, True)
            check(len(raw) == length, "registration length")
            self.observe(n, raw, True)
            return invite.consume(raw)
        if op == "install":
            witnesses = kwargs["keys"]
            check(tuple(map(bytes.fromhex, witnesses)) == self.profiles[n].witnesses, "changed witness")
            bundle = kwargs["bundle"]
            check(self.trust.setdefault("witnesses", witnesses) == witnesses and
                  self.trust.setdefault("initial", bundle) == bundle, "inconsistent state")
            self.observe(n, encode(n, bundle))
            return Lab.ask(self, n, "update")
        return super().ask(n, op, **kwargs)

    def exercise_live(self, src, fault, early):
        result = super().exercise_live(src, fault, early)
        return dict(result, local_sha256=self.local_hash)

    def split(self):
        self.fingerprints()
        groups = []
        for members, path in (((A, B), "local.bin"), ((R, S), "relays.bin")):
            keys = [Ed25519PrivateKey.generate() for _ in PEERS]
            witnesses = [key.public_key().public_bytes_raw().hex() for key in keys]
            pins, checksum = self.bind(witnesses, members, path)
            groups.append((members, keys, pins, checksum))
        rows = [self.ask(n, "public") for n in PEERS]
        profiles = []
        for members, keys, pins, checksum in groups:
            bundle, head = issue(keys, registry(rows), 1, EPOCH, pins.start,
                                 profile=pins.profile, namespace=pins.namespace)
            for n in members:
                self.observe(n, encode(n, bundle))
                status = Lab.ask(self, n, "update")
                check(status["height"] == 1 and status["digest"] == head.hex(), "split enrollment")
            profiles.append(dict(profile=pins.profile.hex(), local_sha256=checksum, head=head.hex()))
        check(profiles[0]["profile"] != profiles[1]["profile"], "same profile")
        refusals = []
        for n, peer in PAIRS:
            hello = self.ask(n, "hello", peer=peer)
            reason = self.hop(n, hello, expected=peer, action=None, rejection="PROFILE_MISMATCH")
            refusals.append([n, peer, reason])
        return dict(schedule="STACK-010-SPLIT", profiles=profiles, refusals=refusals,
                    independent_operators=False, live_finality=False, languages=self.roles)


def mismatch():
    boot, data = Path("/tmp/boot.pcap"), Path("/tmp/transfer.pcap")
    with isolated_links(), boot_links(), ExitStack() as stack, Provisioned(data, boot, stack, R, 8193) as lab:
        report = lab.split()
        report["bootstrap"] = lab.check_boot(boot, expected=12)
        check_no_ip()
        lab.sink.flush()
        check(lab.kinds == {1: 8}, "unexpected BCP traffic")
        # No single C profile covers both groups. Verify all eight HELLOs
        # and both groups' enrollment signatures in the offline replay.
        report.update(pcap_sha256=sha256(data.read_bytes()).hexdigest(),
                      go_binary_sha256=sha256(GO.read_bytes()).hexdigest())
        from ethernet import stats, name
        stats_after = stats()
        deltas = {}
        for src, dst in PAIRS:
            delta = [v-u for v,u in zip(stats_after[src,dst], lab.before[src,dst], strict=True)]
            check(delta == [1, lab.octets[src,dst], 1, lab.octets[dst,src], 0, 0], "split counters")
            deltas[name(src,dst)] = delta
        report.update(link_deltas=deltas)
    return dict(report, links_removed=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["split"]:
        result = mismatch()
    else:
        check(len(sys.argv) == 5 and sys.argv[1] in ("a", "b") and sys.argv[2] in ("r", "s")
              and sys.argv[3] == ("carrier" if sys.argv[2] == "r" else "silent")
              and (sys.argv[4] == "8193" or (sys.argv[4] == "1000000" and
                   (sys.argv[1], sys.argv[2]) in (("a", "r"), ("b", "s")))), "assignment")
        result = run(A if sys.argv[1]=="a" else B, R if sys.argv[2]=="r" else S,
                     sys.argv[3], False, int(sys.argv[4]), Provisioned, "STACK-010")
    print(json.dumps(result, indent=2))
