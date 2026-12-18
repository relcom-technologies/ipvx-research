"""Deterministic fault schedule using real local process exits. No sockets."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from actor import HERE, CRASH, PHASES, RX
from exercise import Lab, check
from network import A, B, R, S, EPOCH, LABELS, PEERS, START, issue, registry
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from transfer import CHUNK


class CrashLab(Lab):
    def __init__(self, directory, source, phase):
        super().__init__()
        self.root, self.source, self.phase = directory, source, phase
        self.dest = B if source == A else A
        self.victim = self.dest if phase in RX else source
        self.material = {n: secrets.token_bytes(96) for n in PEERS}
        self.witnesses = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.keys = [k.public_key().public_bytes_raw().hex() for k in self.witnesses]
        self.previous = None
        self.recovery = self.lost = self.retry = None
        self.primary = True

    def spawn(self, n, reopen=False):
        root = self.root/str(n)
        if not reopen:
            root.mkdir(mode=0o700)
        read, write = os.pipe()
        with os.fdopen(read, "rb") as reader:
            with os.fdopen(write, "wb") as writer:
                writer.write(self.material[n])
            self.processes[n] = subprocess.Popen(
                [sys.executable, "-I", "-B", str(HERE/"actor.py"), str(n), str(root),
                 str(self.source), str(reader.fileno()), "reopen" if reopen else "create"],
                pass_fds=(reader.fileno(),), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={})

    def __enter__(self):
        try:
            for n in PEERS:
                self.spawn(n)
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def install(self, n):
        remote = {A:B, B:A}.get(n)
        answer = self.ask(n, "install", bundle=self.bundle, keys=self.keys,
                          name=LABELS[remote].decode() if remote else None)
        check((answer["height"], answer["digest"], answer["resolved"]) == (1, self.pin.hex(), remote),
              "unexpected bootstrap")
        return answer

    def restart(self):
        n = self.victim
        check(self.stop(n) == CRASH, "unexpected exit")
        self.ms += 1000
        self.spawn(n, reopen=True)
        check(self.ask(n, "public") == self.registrations[n-1], "different endpoint")
        self.recovery = self.install(n)
        check(self.recovery["empty_sessions"], "resumed a link session")
        self.connect()
        peer, wire = self.previous
        rejection = self.hop(peer, wire, expected=n, action=None, rejection="AUTH_FAILED")
        self.recovery["old_session"] = rejection
        check(self.stop(R) == 0, "primary did not exit")
        for endpoint in (self.source, self.dest):
            self.ask(endpoint, "down", peer=R)
        self.primary = False

    def expect_exit(self, operation):
        try:
            operation()
        except ValueError as exc:
            check(str(exc) == f"peer {self.victim} reply", "unrelated command failure")
            self.restart()
            return
        raise RuntimeError("fault did not stop the child")

    def exchange(self, a, b, frame, cut=False):
        via = R if self.primary else S
        first = self.hop(a, frame, expected=via, action="FORWARD")
        if b == self.victim:
            self.previous = via, first["out"]
        def finish():
            return self.hop(via, first["out"], expected=b, action="DELIVER")
        if cut:
            self.expect_exit(finish)
            return first, None
        second = finish()
        check(all(first[k] == second[k] for k in ("kind","message","packet","immutable")), "hop mismatch")
        return first, second

    def transfer(self, size):
        a,b = self.source,self.dest
        self.registrations = [self.ask(n, "public") for n in PEERS]
        self.bundle, self.pin = issue(self.witnesses, registry(self.registrations), 1, EPOCH, START)
        for n in PEERS:
            self.install(n)
        self.connect()
        original = self.ask(a, "start", size=size)
        chunks = (size+CHUNK-1)//CHUNK
        at = chunks if self.phase in ("before-link", "after-link") else chunks//2
        emitted = alternate = 0
        while emitted <= chunks+1:
            if self.primary and self.phase == "after-reserve" and emitted >= at:
                self.ask(a, "arm", phase=self.phase)
                self.expect_exit(lambda: self.ask(a, "poll"))
            response = self.ask(a, "poll")
            if response["done"]:
                break
            batch = response["frames"]
            check(1 <= len(batch) <= 8, "window stalled")
            for i, data in enumerate(batch):
                emitted += 1
                cut = (self.primary and i == len(batch)-1 and emitted >= at and self.phase != "after-reserve")
                if cut:
                    self.ask(self.victim, "arm", phase=self.phase)
                if not self.primary:
                    alternate += 1
                first, result = self.exchange(a, b, data, cut and b == self.victim)
                identity = {k:first[k] for k in ("message","packet")}
                if cut and self.phase != "sender-commit":
                    self.lost = identity
                elif self.lost and self.retry is None:
                    check(identity["message"] == self.lost["message"] and identity["packet"] != self.lost["packet"]
                          and result["disposition"] == "DUPLICATE", "incorrect replay")
                    self.retry = identity
                elif result:
                    check(result["disposition"] == "NEW", "unexpected duplicate")
                if result:
                    _, reply = self.exchange(b, a, result["out"], cut and a == self.victim)
                    if reply:
                        check(reply["disposition"] == "RECEIPT" and reply["message"] == identity["message"],
                              "wrong receipt")
            self.ms += 1
        else:
            raise RuntimeError("excess data")
        check(self.recovery and alternate and bool(self.lost) == bool(self.retry), "no recovery")
        check(emitted == chunks+int(self.retry is not None), "wrong attempt count")
        output = self.ask(b, "result")
        check(output == dict(size=size, digest=original), "wrong file")
        probe = self.ask(a, "probe")
        next_state, tip = issue(self.witnesses, registry(self.registrations, [a,b]), 2,
                                EPOCH+self.ms//1000, self.pin)
        for n in (a, b, S):
            changed = self.ask(n, "install", bundle=next_state)
            check(changed["digest"] == tip.hex(), "missed withdrawal")
        rejected = self.hop(a, probe, expected=S, action=None, rejection="POLICY_DENIED")
        no_path = self.ask(a, "probe", rejection="NO_AUTHORIZED_ROUTE")
        sender, receiver = self.ask(a, "inspect"), self.ask(b, "inspect")
        check((sender["requests"], sender["receipts"], sender["completed"], sender["deliveries"]) ==
              (chunks+1, chunks, chunks, 0), "sender rows")
        check((receiver["deliveries"], receiver["requests"], receiver["receipts"]) ==
              (chunks, 0, 0), "receiver rows")
        return dict(phase=self.phase, stopped=self.victim, source=a, destination=b, bytes=size,
                    original=original, saved=output["digest"], chunks=chunks, emitted=emitted,
                    via_alternate=alternate, lost=self.lost, retry=self.retry, reopened=self.recovery,
                    refused=rejected, no_path=no_path, sender=sender, receiver=receiver,
                    checkpoint_after_withdrawal=tip.hex())


def run(phase, *, source=A, size=8193):
    check(phase in PHASES and source in LABELS and 4096 <= size <= 1000000, "parameters")
    with tempfile.TemporaryDirectory() as work, CrashLab(Path(work), source, phase) as lab:
        return lab.transfer(size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--bytes", type=int, default=8193)
    args = parser.parse_args()
    print(json.dumps(run(args.phase, source=B if args.reverse else A, size=args.bytes), indent=2))
