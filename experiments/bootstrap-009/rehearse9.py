"""Two local deployments. Keep only public bytes and observed process outcomes."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import witness9
from bodies8 import messages, verify_initial
from rehearse import digest, invoke, require, selected, SLOTS


def interrupt(boundary, args):
    """Kill only this disposable test child at its actual sync boundary."""
    def stop(stage):
        if stage == boundary:
            os.kill(os.getpid(), signal.SIGKILL)

    witness9.command(args, sys.stdin.buffer.read(witness9.LIMIT+1), synced=stop)
    raise RuntimeError("missed interruption")


class Witness:
    def __init__(self, base, slot):
        self.home = base/"local"/str(slot)
        self.log = base/"journals"/str(slot)
        self.cache = self.home/"cache"
        self.slot = slot
        self.public = self.call("init", b"", slot, self.log)

    def call(self, operation, data, *args, refuse=False, kill=None):
        target = [HERE/"rehearse9.py", "interrupt", kill] if kill else [HERE/"witness9.py"]
        cmd = [sys.executable, "-I", "-B", *target, operation, self.home, *map(str, args)]
        result = subprocess.run(cmd, input=data, capture_output=True, timeout=20)
        triple = (result.returncode, result.stdout, result.stderr)
        if kill:
            require(triple == (-signal.SIGKILL, b"", b""), "interruption")
            return
        if refuse:
            require(triple == (1, b"", b"REJECT\n"), "expected refusal")
            return
        require(result.returncode == 0 and not result.stderr, "witness "+operation)
        reply = result.stdout
        if operation == "init":
            require(len(reply) == 32, "witness public key")
        else:
            require(len(reply) == 65 and reply[0] == self.slot, "vote")
        return reply

    def recover(self, source, raw, final, other, fault):
        def vote(**kwargs):
            return self.call("withdraw", raw, source, digest(final), **kwargs)

        prior = vote(kill=fault if fault != "lost_both" else None)
        require((self.log/"decision.bin").is_file(), "journal decision absent")
        decision = self.cache/"decision.bin"
        require(decision.is_file() == (fault != "journal"), "incorrect fault boundary")
        if fault == "lost_both":
            decision.unlink()
            (self.cache/"initial.bin").unlink()
        # The competing request arrives first. It has a valid quorum and digest.
        self.call("withdraw", raw, 3-source, digest(other), refuse=True)
        recovered = vote()
        require(prior is None or prior == recovered, "recovery changed vote")
        with witness9.store8.locked(self.cache) as mirror:
            require(mirror.decision == bytes([source])+witness9.digest(final), "local decision")
            require(mirror.initial is not None, "missing local predecessor")
        require(vote() == recovered, "retry changed vote")
        hidden = self.log.with_suffix(".offline")
        self.log.rename(hidden)
        try:
            vote(refuse=True)
            require(not self.log.exists(), "journal recreated")
        finally:
            hidden.rename(self.log)
        require(vote() == recovered, "journal restore")
        action = dict(slot=self.slot, fault=fault, first_reply_bytes=len(prior or b""),
                      first_exit="normal" if prior else "SIGKILL", conflict_first="REJECT",
                      journal_unavailable="REJECT", retry_identical=True,
                      recovered_vote_sha256=digest(recovered))
        return recovered, action


def exercise(tool, destination, source, private):
    from relay9 import Lab, devices, enroll

    mask = {1: 14, 2: 7}[source]
    survivors = selected(mask)
    (private/"local").mkdir(mode=0o700)
    (private/"journals").mkdir(mode=0o700)
    witnesses = {s: Witness(private, s) for s in SLOTS}
    actors, pairs = devices()
    keys = b"".join(w.public for w in witnesses.values())
    roster = keys+pairs
    net, ns = secrets.token_hex(32), secrets.token_hex(20)
    local = invoke(tool, ("roster", net, ns), roster)
    require(local == b"IXP3"+bytes.fromhex(net+ns)+keys+b"".join(
        bytes.fromhex(digest(pairs[i:i+64])) for i in range(0, 256, 64)), "commissioned roster")
    pin = digest(local)
    enrollment = enroll(actors, local, invoke(tool, ("questions",), local))
    base = local+enrollment
    initial, unused = messages(local, enrollment, None)
    require(unused is None, "unexpected second statement")
    votes = {s: w.call("initial", base, pin) for s, w in witnesses.items()}
    first = b"".join(votes.values())
    verify_initial(local, initial, first)
    for slot in survivors:
        w = witnesses[slot]
        (w.cache/"initial.bin").unlink()
        require(w.call("initial", base, pin) == votes[slot]
                and (w.cache/"initial.bin").is_file(), "initial recovery")
    controls, changes = {}, {}
    actions = []
    relays = (3, 4)
    for relay in relays:
        with Lab(source, relay, local, actors, enrollment, first) as control:
            controls[str(relay)] = control.unchanged()

    with ExitStack() as stack:
        held = {r: stack.enter_context(Lab(source, r, local, actors, enrollment, first))
                for r in relays}
        require(all(not (w.log/"decision.bin").exists() for w in witnesses.values()),
                "decision before both queues")
        start, final = messages(local, enrollment, source)
        other = messages(local, enrollment, 3-source)[1]
        require(start == initial and final != other, "successor")
        paired = b""
        for slot, fault in zip(survivors, ("journal", "mirror", "lost_both"), strict=True):
            recovered, action = witnesses[slot].recover(source, base+first, final, other, fault)
            actions.append(action)
            paired += votes[slot]+recovered[1:]
        pcap = invoke(tool, ("assemble", source), base+paired)
        heads = json.loads(invoke(tool, ("check", source, pin), local+pcap))
        require((heads["initial"], heads["final"]) == (digest(initial), digest(final)), "identity")
        for r in relays:
            changes[str(r)] = held[r].withdraw(pcap)

    boot = destination/"registry"
    (boot/f"{source}-first.bin").write_bytes(first)
    path = boot/f"{source}-{mask}"
    path.mkdir()
    for name, data in {"source.txt": f"{source}\n".encode(), "roster.bin": roster, "local.bin": local,
                       "enroll.bin": enrollment, "votes.bin": paired, "boot.pcap": pcap}.items():
        (path/name).write_bytes(data)
    result = dict(controls=controls, changes=changes)
    (destination/f"paths-{source}.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    return dict(source=source, mask=mask, first_restored=survivors, approvals=actions,
                withheld=next(s for s in SLOTS if s not in survivors), **heads)


def series(tool, destination):
    require(tool.is_absolute() and tool.is_file() and destination.is_absolute(), "paths")
    destination.mkdir(mode=0o700)
    (destination/"registry").mkdir(mode=0o700)
    results = []
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home:
            results.append(exercise(tool, destination, source, Path(home).resolve()))
        require(not Path(home).exists(), "private directory remains")
    return dict(runs=results, private_homes_removed=True, independent_operators_established=False,
                live_registry=False, physical_links=False)


if __name__ == "__main__":
    if len(sys.argv) > 3 and sys.argv[1] == "interrupt":
        interrupt(sys.argv[2], sys.argv[3:])
    if len(sys.argv) != 3:
        sys.exit("usage: rehearse9.py ABSOLUTE_FOUNDING NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    print(json.dumps(series(*map(Path, sys.argv[1:])), indent=2, sort_keys=True))
