"""STACK-011. The issuer sends updates over Ethernet after all command pipes close."""
import json
from pathlib import Path
import select
from struct import pack
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("stack-010", "bootstrap-004")]
from local_lab import Provisioned, save, A, B, R, S, EPOCH, check, run, Ed25519PrivateKey
from link_record import encode, wrap
from network import digest
from rotate import BODY, POLICY, DOMAIN, key_hash


def sign(group, label, mask, body):
    message = DOMAIN+label+b"\0"+body
    return bytes([mask])+b"".join(k.sign(message) for i,k in enumerate(group) if mask & (1 << i))


class ChangeLab(Provisioned):
    program = HERE/"change_peer.py"
    delay_relay = False

    def exercise_live(self, src, fault, early):
        check(not early, "wrong scenario")
        self.members = (3-src, src, S)
        self.offset = 9 if self.object_size == 8193 else 25
        self.switch = EPOCH+self.offset
        self.incoming = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.keys = tuple(k.public_key().public_bytes_raw() for k in self.incoming)
        report = super().exercise_live(src, fault, early)
        return dict(report, policy_sha256=digest(self.policy).hex())

    def activation(self):
        return dict(super().activation(), policy=self.policy.hex())

    def quiet_until(self, delay):
        # Observe rather than filtering the links. A BCP frame during
        # this interval fails the run and must remain in the capture.
        deadline = self.offset*1000000+delay
        while (remaining := deadline-self.elapsed()) > 0:
            ready = select.select(list(self.reverse), [], [], remaining/1000000)[0]
            self.drain(ready)
            check(not ready, "traffic before new sessions")

    def observe(self, n, raw, reply=False):
        if self.delay_relay and n == S:
            self.quiet_until(1200000)
            self.delay_relay = False
        return super().observe(n, raw, reply)

    def send_round(self, members, payload, stage):
        for n in members:
            self.observe(n, payload(n))
            self.wait(n, stage)

    def checkpoint(self, keys, data, height, timestamp, prior):
        issue = super().checkpoint
        if height == 1:
            first, identity = issue(keys, data, height, timestamp, prior)
            self.policy = POLICY.pack(b"IXP4", bytes.fromhex(self.local_hash), 1,
                                      identity, self.switch, key_hash(self.keys))
            save("policy.bin", self.policy)
            return first, identity

        if height == 2:
            check(self.elapsed() < self.offset*1000000, "recovery missed rotation")
            for n in self.members:
                when = self.wait(n, "closed")["at_us"]
                check(0 <= when-self.offset*1000000 <= 350000, "late local cutoff")
            self.quiet_until(350000)
            old, before = issue(keys, data, height, self.switch, prior)
            new, after = issue(self.incoming, data, height, self.switch, prior)
            check(before == after, "different renewal body")
            p = self.profiles[A]
            body = BODY.pack(b"IXR4", p.profile, p.start, 1, prior, 0, 1, key_hash(p.witnesses),
                             b"".join(self.keys), self.switch, after)
            proof = body+sign(keys, b"old", 15, body)+sign(self.incoming, b"new", 14, body)
            self.send_round(self.members, lambda n: encode(n, old), "unproved")
            self.send_round(self.members, lambda n: wrap(n, proof), "buffered")
            self.send_round(self.members, lambda n: encode(n, old), "retired")
            self.delay_relay = True
            return new, after

        check(height == 3 and not self.delay_relay, "missing handover")
        old, before = issue(keys, data, height, timestamp, prior)
        new, after = issue(self.incoming, data, height, timestamp, prior)
        check(before == after, "different withdrawal body")
        dst, src, relay = self.members
        self.send_round((relay, dst, src), lambda n: encode(n, old), "obsolete")
        return new, after

    def check_boot(self, path, *, expected):
        check(expected == 18, "expected the refresh scenario")
        # Six extra frames per survivor would include the two normal
        # updates. Count the certificate and the three refusals only.
        return super().check_boot(path, expected=expected+4*len(self.members))


if __name__ == "__main__":
    check(len(sys.argv) == 5 and sys.argv[1] in ("a", "b") and sys.argv[2] in ("r", "s")
          and sys.argv[3] == ("carrier" if sys.argv[2] == "r" else "silent")
          and (sys.argv[4] == "8193" or (sys.argv[4] == "1000000" and
               (sys.argv[1], sys.argv[2]) in (("a", "r"), ("b", "s")))), "assignment")
    result = run(A if sys.argv[1]=="a" else B, R if sys.argv[2]=="r" else S,
                 sys.argv[3], False, int(sys.argv[4]), ChangeLab, "STACK-011")
    print(json.dumps(result, indent=2))
