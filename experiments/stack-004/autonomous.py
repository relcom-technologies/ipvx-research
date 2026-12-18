"""Controller for the isolated STACK-004 fixture. No commands after activation."""
from contextlib import ExitStack
import json
from pathlib import Path
import select
from struct import pack
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-002"))
from native_lab import NativeLab, boot_links, isolated_links
from link_record import encode
from network import A, B, R, S, PEERS, EPOCH, PROFILE, REGISTRY, START, issue, registry
from exercise import Ed25519PrivateKey
from links import check, carrier, incoming, ip, name


class Fixture(NativeLab):
    program = HERE/"live.py"
    frame_limit = 294
    deadline_us = 5000000
    object_size = 8193
    recovery_chunks = 1
    before_retry = 23
    retries = duplicates = 1
    repair_duplicates = 0
    delayed_receipts = 0
    namespace = REGISTRY
    initial_anchor = START

    def prepare(self, witnesses):
        """Optional local provisioning before the first enrollment."""

    def checkpoint(self, keys, data, height, timestamp, prior):
        return issue(keys, data, height, timestamp, prior,
                     profile=self.profile, namespace=self.namespace)

    def activation(self):
        return dict(op="go", ms=0, origin=self.origin)

    def elapsed(self):
        return (time.monotonic_ns()-self.origin)//1000

    def drain(self, ready):
        for sock in ready:
            dst, src = self.reverse[sock]
            raw = incoming(sock, dst, src)
            stamp = self.capture_time()
            self.sink.write(pack("<IIII", *stamp, len(raw), len(raw))+raw)
            self.frames[src,dst] += 1
            self.octets[src,dst] += len(raw)
            self.kinds[raw[20]] += 1
            self.counts["full"] += 1
            self.sizes["full"] += len(raw)-14
            check(self.counts["full"] <= self.frame_limit, "unexpected frame")

    def boundary(self, count):
        deadline = self.elapsed()+250000
        while self.counts["full"] < count:
            check(self.elapsed() < deadline, "missing capture before transition")
            self.drain(select.select(list(self.reverse), [], [], 0.01)[0])
        check(self.counts["full"] == count, "excess frames before transition")

    def wait(self, n, stage):
        pipe = self.processes[n].stdout
        while True:
            check(self.elapsed() < self.deadline_us, "controller deadline")
            ready = select.select([pipe, *self.reverse], [], [], 0.1)[0]
            self.drain([k for k in ready if k != pipe])
            if pipe in ready:
                line = pipe.readline(4097)
                check(line.endswith(b"\n") and len(line) <= 4096, f"actor {n} missing {stage}")
                reply = json.loads(line)
                if stage == "result":
                    check(set(reply) == {"result"}, f"actor {n} failed {reply.get('reject')}")
                    return reply["result"]
                check(reply["stage"] == stage, "unexpected event")
                return reply

    def exercise_live(self, src, fault, early):
        dst = 3-src
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        witnesses = [key.public_key().public_bytes_raw().hex() for key in keys]
        self.prepare(witnesses)
        rows = [self.ask(n, "public") for n in PEERS]
        first, head = self.checkpoint(keys, registry(rows), 1, EPOCH, self.initial_anchor)
        for n in PEERS:
            ready = self.ask(n, "install", bundle=first, keys=witnesses)
            check(ready["height"] == 1 and ready["digest"] == head.hex(), "registration")
        self.connect()
        checksum = self.ask(src, "start", size=self.object_size)
        check(self.counts["full"] == 20, "setup")
        self.reverse = {sock: pair for pair, sock in self.taps.items()}
        self.origin = time.monotonic_ns()
        for n in (R, S, dst, src):
            pipe = self.processes[n].stdin
            pipe.write(json.dumps(self.activation()).encode()+b"\n")
            pipe.close()

        actors = {R: self.wait(R, "result")}
        check(self.stop(R) == 0, "primary exit")
        times = dict(exit_us=self.elapsed())
        if fault == "carrier":
            # A tap on an administratively down veth wakes with ENETDOWN.
            # Account for the initial DATA and half-return before lowering
            # those two ports. Kernel counters still cover all eight ends.
            self.boundary(self.before_retry)
            for n in (A, B):
                del self.reverse[self.taps[R,n]]
                ip("link", "set", "dev", name(R,n), "down")
        for n in (A, B):
            carrier(n, R, int(fault == "silent"))
        times["checked_us"] = self.elapsed()
        self.wait(src, "resumed")
        times["ack_us"] = self.elapsed()
        recovered = self.before_retry+4*self.retries
        self.boundary(recovered)
        if not early:
            bundle, head = self.checkpoint(keys, registry(rows), 2, EPOCH+self.elapsed()//1000000, head)
            self.trust["refresh"] = bundle
            times["refresh_us"] = self.elapsed()
            for n in (dst, src, S):
                self.observe(n, encode(n, bundle))
                check(self.wait(n, "advanced")["digest"] == head.hex(), "refresh identity")
            self.wait(S, "held")
            self.boundary(self.frame_limit)
        revoke, last = self.checkpoint(keys, registry(rows, [src, dst]), 2 if early else 3,
                                      EPOCH+self.elapsed()//1000000, head)
        self.trust["withdrawal"] = revoke
        times["withdraw_us"] = self.elapsed()
        for n in (S, dst, src):
            self.observe(n, encode(n, revoke))
            actors[n] = self.wait(n, "result")
            check(actors[n]["heads"][-1] == last.hex(), "withdrawal identity")
        while ready := select.select(list(self.reverse), [], [], 0)[0]:
            self.drain(ready)
        check(self.counts["full"] == (recovered if early else self.frame_limit), "frame total")
        a, b = actors[src], actors[dst]
        count = self.recovery_chunks if early else (self.object_size+127)//128
        receipts = {"RECEIPT": count}
        if self.delayed_receipts:
            receipts["DUPLICATE_RECEIPT"] = self.delayed_receipts
        check(a["prefix"] == b["prefix"] == (128*self.recovery_chunks if early else self.object_size) and
              a["counts"] == receipts and
              b["counts"] == {"NEW": count, "DUPLICATE": self.duplicates+self.repair_duplicates+self.delayed_receipts}
              and actors[R]["counts"] == {"FORWARD": 2*self.recovery_chunks-self.retries+self.duplicates+2*self.delayed_receipts}
              and actors[S]["counts"] == {"FORWARD": 2*(count-self.recovery_chunks+self.retries)+self.repair_duplicates},
              "stream accounting")
        check(a["refusal"] == "NO_AUTHORIZED_ROUTE" and actors[S]["refusal"] == "POLICY_DENIED", "refusal")
        for n, expected in ((src, "receipt timeout"), (dst, "alternate duplicate")):
            failure = actors[n]["failure"]
            check(failure["peer"] == R and failure["reason"] == ("carrier" if fault == "carrier" else expected),
                  "wrong detection")
            check(actors[R]["stopped_us"] <= failure["at_us"] <= a["resumed_us"], "detection clock")
            if fault == "carrier":
                check(0 <= failure["at_us"]-times["exit_us"] <= 500000, "slow carrier detection")
        check(0 < a["resumed_us"]-actors[R]["stopped_us"] <= 2000000, "slow recovery")
        if not early:
            check(b["result"]["size"] == self.object_size and b["result"]["digest"] == checksum, "content mismatch")
            self.endpoints["result"] = dict(nft=dst, stream=b["result"]["stream"],
                                             signature=b["result"]["signature"])
        return dict(scope="isolated veth with autonomous data loop and synthetic issuer",
                    source_nft=src, bytes=self.object_size, profile=self.profile.hex(), source_sha256=checksum,
                    fault=fault, early=early, actors=actors, times=times, full_frames=self.counts["full"],
                    body_bytes=dict(self.sizes), independent_operators=False, live_finality=False)


def run(source, fault, early):
    boot, data = Path("/tmp/boot.pcap"), Path("/tmp/transfer.pcap")
    with isolated_links(), boot_links(), ExitStack() as stack, Fixture(data, boot, stack) as lab:
        report = lab.exercise_live(source, fault, early)
        report.update(lab.verify(data))
        report["bootstrap"] = lab.check_boot(boot, expected=15 if early else 18)
    return dict(report, links_removed=True)


if __name__ == "__main__":
    check(len(sys.argv) == 4 and sys.argv[1] in ("A","B") and sys.argv[2] in ("carrier","silent")
          and sys.argv[3] in ("refresh","withdraw"), "parameters")
    print(json.dumps(run(A if sys.argv[1]=="A" else B, sys.argv[2], sys.argv[3]=="withdraw"), indent=2))
