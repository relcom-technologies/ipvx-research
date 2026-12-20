"""Drive four isolated local test actors via pipes. No external interfaces."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from network import A, B, R, S, EPOCH, START, HERE, LABELS, LINKS, PEERS, issue, registry
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


class Lab:
    program = HERE / "peer.py"

    def __init__(self):
        self.processes = {}
        self.ms = 0
        self.counts = Counter()
        self.sizes = Counter()

    def __enter__(self):
        try:
            for n in PEERS:
                self.processes[n] = subprocess.Popen(
                    [sys.executable, "-I", "-B", str(self.program), str(n)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={})
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def stop(self, n):
        p = self.processes.pop(n)
        try:
            p.stdin.close()
            try:
                code = p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise
            return code
        finally:
            p.stdout.close()

    def __exit__(self, kind, value, tb):
        errors = []
        for n in list(self.processes):
            try:
                if self.stop(n) != 0:
                    errors.append(n)
            except (OSError, subprocess.TimeoutExpired):
                errors.append(n)
        if kind is None:
            check(not errors, "peer did not stop")

    def ask(self, n, op, *, rejection=None, **kw):
        proc = self.processes[n]
        request = json.dumps(dict(op=op, ms=self.ms, **kw), separators=(",", ":")).encode()+b"\n"
        proc.stdin.write(request)
        proc.stdin.flush()
        # Bound the entire reply, including a stalled partial line.
        end = time.monotonic()+10
        line = bytearray()
        while not line.endswith(b"\n"):
            remaining = end-time.monotonic()
            check(remaining > 0 and select.select([proc.stdout], [], [], remaining)[0],
                  f"peer {n} timeout")
            part = os.read(proc.stdout.fileno(), 65537-len(line))
            check(part and len(line)+len(part) <= 65536, f"peer {n} reply")
            line.extend(part)
        reply = json.loads(line)
        if rejection is not None:
            check(reply == {"reject": rejection}, f"expected {rejection} at {n} for {op}")
            return rejection
        check(set(reply) == {"result"}, f"peer {n} {op} rejected {reply.get('reject')}")
        return reply["result"]

    def hop(self, source, wire, *, expected, action, rejection=None):
        target = wire["to"]
        check(target == expected and ((source, target) in LINKS or (target, source) in LINKS), "wrong hop")
        length = len(bytes.fromhex(wire["body"]))
        check(0 < length <= 1500, "oversize frame")
        self.counts[wire["mode"]] += 1
        self.sizes[wire["mode"]] += length
        reply = self.ask(target, "receive", peer=source, wire=wire, rejection=rejection)
        if rejection is None:
            check(reply["action"] == action and reply["kind"] == wire["kind"], "wrong peer action")
        return reply

    def connect(self):
        for a,b in LINKS:
            hello = self.ask(a, "hello", peer=b)
            challenge = self.hop(a, hello, expected=b, action="PENDING_CHALLENGE")["out"]
            confirm = self.hop(b, challenge, expected=a, action="CONFIRM_SESSION")["out"]
            done = self.hop(a, confirm, expected=b, action="ADMIT_SESSION")
            check(done["out"] is None, "unexpected handshake")
        for a,b in ((A,B), (B,A)):
            for relay in (R,S):
                origin = self.ask(a, "announce", peer=relay)
                suffix = self.hop(a, origin, expected=relay, action="CACHE_ROUTE")["out"]
                done = self.hop(relay, suffix, expected=b, action="CACHE_ROUTE")
                check(done["out"] is None, "unexpected route")

    def deliver(self, a, relay, b, wire):
        first = self.hop(a, wire, expected=relay, action="FORWARD")
        second = self.hop(relay, first["out"], expected=b, action="DELIVER")
        for field in ("immutable", "message", "packet", "kind"):
            check(first[field] == second[field], "relay changed signed payload")
        return second

    def exercise(self, source, size, compact):
        check(source in LABELS and 4096 <= size <= 1_000_000, "exercise parameters")
        destination = B if source == A else A
        witnesses = [Ed25519PrivateKey.generate() for _ in range(4)]
        trust = [k.public_key().public_bytes_raw().hex() for k in witnesses]
        registrations = [self.ask(n, "public") for n in PEERS]
        first, identity = issue(witnesses, registry(registrations), 1, EPOCH, START)
        for n in PEERS:
            other = {A:B, B:A}.get(n)
            name = LABELS[other].decode() if other else None
            initial = self.ask(n, "install", bundle=first, keys=trust, compact=compact, name=name)
            check(initial == dict(height=1, digest=identity.hex(), resolved=other), "bootstrap mismatch")
        self.connect()
        original = self.ask(source, "start", size=size)
        chunks = (size+127)//128
        primary = True
        lost = retry = None
        new = dup = returned = 0
        start = time.monotonic_ns()
        for _ in range(2*chunks+10):
            response = self.ask(source, "poll")
            if response["done"]:
                check(not response["frames"], "frames after completion")
                break
            batch = response["frames"]
            check(1 <= len(batch) <= 8, "window stalled or exceeded")
            for i, data in enumerate(batch):
                relay = R if primary else S
                accepted = self.deliver(source, relay, destination, data)
                if accepted["disposition"] == "NEW":
                    new += 1
                else:
                    check(accepted["disposition"] == "DUPLICATE" and lost and not primary, "unexpected replay")
                    check(accepted["message"] == lost["message"] and accepted["packet"] != lost["packet"],
                          "retry identity")
                    retry = {field: accepted[field] for field in ("message", "packet")}
                    dup += 1
                receipt = accepted["out"]
                check(receipt["kind"] == 6 and receipt["to"] == relay, "wrong receipt path")
                if primary and 2*new >= chunks and i == len(batch)-1:
                    check(new < chunks, "failure too late")
                    lost = dict(at_chunk=new, message=accepted["message"], packet=accepted["packet"])
                    check(self.stop(R) == 0, "relay did not exit")
                    for n in (source, destination):
                        self.ask(n, "down", peer=R)
                    primary = False
                    self.ms += 1000
                    continue
                reply = self.deliver(destination, relay, source, receipt)
                check(reply["disposition"] == "RECEIPT" and reply["out"] is None and
                      reply["message"] == accepted["message"], "wrong receipt")
                returned += 1
            self.ms += 1
        else:
            raise ValueError("no completion")
        elapsed = (time.monotonic_ns()-start)//1_000_000
        result = self.ask(destination, "result")
        check(result == dict(size=size, digest=original), "end-to-end mismatch")
        check(lost and retry and (new, dup, returned) == (chunks, 1, chunks), "delivery counters")
        check(bool(self.counts["compact"]) == compact, "encoding not exercised")

        # Keep a fresh packet bound to C, publish L, then try the packet at S.
        pending = self.ask(source, "probe")
        next_state, next_id = issue(witnesses, registry(registrations, [source, destination]),
                                    2, EPOCH+self.ms//1000, identity)
        for n in (S, destination, source):
            accepted = self.ask(n, "install", bundle=next_state)
            check(accepted["height"] == 2 and accepted["digest"] == next_id.hex(), "missed withdrawal")
        rejected = self.hop(source, pending, expected=S, action=None, rejection="POLICY_DENIED")
        no_path = self.ask(source, "probe", rejection="NO_AUTHORIZED_ROUTE")
        return dict(scope="local four-process exercise", compact=compact, source_nft=source,
                    destination_nft=destination, resolved_name=LABELS[destination].decode(),
                    bytes=size, source_sha256=original, destination_sha256=result["digest"],
                    initial_checkpoint=identity.hex(), final_checkpoint=next_id.hex(),
                    full_frames=self.counts["full"], compact_records=self.counts["compact"],
                    body_bytes=dict(self.sizes), primary_stopped=True, dropped_receipt=lost,
                    alternate_retry=retry, new_deliveries=new, duplicates=dup,
                    completed_receipts=returned, relay_after_withdrawal=rejected,
                    source_after_withdrawal=no_path, local_transfer_ms=elapsed)


def run(source=A, size=8193, compact=False):
    with Lab() as lab:
        return lab.exercise(source, size, compact)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bytes", type=int, default=8193)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--compact", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(B if args.reverse else A, args.bytes, args.compact), indent=2))
