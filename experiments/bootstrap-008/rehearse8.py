"""Run one fixed two-decision exercise locally and retain public outputs only."""
from pathlib import Path
import json
import secrets
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from bodies8 import messages, verify_initial
from rehearse import digest, flip, invoke, require, selected, SLOTS


def exercise(tool, destination, source, stores):
    accepted, refused = [], []
    mask = {1: 14, 2: 7}[source]
    survivors = selected(mask)

    def home(s):
        return stores / f"witness{s}"

    def witness(data, op, slot, *args, error=None):
        cmd = [sys.executable, "-I", "-B", HERE/"witness8.py", op, home(slot), *map(str, args)]
        result = subprocess.run(cmd, input=data, capture_output=True, timeout=20)
        if error:
            require((result.returncode, result.stdout, result.stderr) == (1, b"", b"REJECT\n"), error)
            refused.append(error)
            return
        require(result.returncode == 0 and not result.stderr, op)
        require(len(result.stdout) == (32 if op == "init" else 65), "command output")
        if op != "init":
            require(result.stdout[0] == slot, "wrong witness")
        accepted.append(op)
        return result.stdout

    # Enrollment is identical for both later options. In this fixed lab
    # the device command needs a legacy source argument and never votes.
    keys = b"".join(witness(b"", "init", s, s) for s in SLOTS)
    devices = [stores/f"device{s}" for s in SLOTS]
    roster = keys + b"".join(invoke(tool, ("init", "device", s, 1, d), b"")
                             for s, d in zip(SLOTS, devices))
    net, ns = secrets.token_hex(32), secrets.token_hex(20)
    local = invoke(tool, ("roster", net, ns), roster)
    expected = b"IXP3"+bytes.fromhex(net+ns)+keys+b"".join(
        bytes.fromhex(digest(roster[k:k+64])) for k in range(128, 384, 64))
    require(expected == local, "public binding")
    pin = digest(expected)
    questions = invoke(tool, ("questions",), local)
    require(len(questions) == 332, "challenges")
    enrollment = b""
    for i, d in enumerate(devices):
        q = questions[83*i:83*(i+1)]
        invoke(tool, ("bind", d, pin), local)
        enrollment += q+invoke(tool, ("enroll", d), q)
    base = local+enrollment
    initial, unused = messages(local, enrollment, None)
    require(unused is None, "premature successor")
    witness(base, "initial", 1, digest(flip(local)), error="wrong pins")
    witness(flip(base), "initial", 1, pin, error="bad enrollment")
    witness(base, "withdraw", 1, 1, digest(initial), error="unsigned initial state")

    votes = {s: witness(base, "initial", s, pin) for s in (1, 2, 3)}
    quorum = b"".join(votes.values())
    verify_initial(local, initial, quorum)
    # Negative control only. A valid quorum cannot replace local consent.
    candidate = digest(messages(local, enrollment, 1)[1])
    witness(base+quorum, "withdraw", 4, 1, candidate, error="no local initial vote")
    require(not (home(4)/"decision.bin").exists(), "unexpected vote")
    votes[4] = witness(base, "initial", 4, pin)
    first = b"".join(votes.values())
    verify_initial(local, initial, first)
    for s in SLOTS:
        require({f.name for f in home(s).iterdir()} == {"initial.bin", "seed.bin"},
                "unexpected private state")
    (destination/f"{source}-first.bin").write_bytes(first)

    # Every witness command above has exited. One signer receives no more calls.
    before, after = messages(local, enrollment, source)
    contrary = messages(local, enrollment, 3-source)[1]
    require(before == initial and after != contrary, "direction")
    accept = digest(after)
    other = digest(contrary)
    present = b"".join(votes[s] for s in survivors)
    s = survivors[0]
    for label, blob, approval in (
            ("two initial votes", present[:130], accept),
            ("duplicate slot", present[:130]+present[:65], accept),
            ("damaged vote", flip(present), accept),
            ("bad fourth vote", flip(first), accept),
            ("wrong successor", present, other),
            ("truncated", present[:-1], accept),
            ("too long", first+b"!", accept)):
        witness(base+blob, "withdraw", s, source, approval, error=label)
    require(not (home(s)/"decision.bin").exists(), "rejection changed approval")
    combined = b""
    for s in survivors:
        second = witness(base+present, "withdraw", s, source, accept)
        require(second == witness(base+first, "withdraw", s, source, accept), "reopened vote")
        witness(base+present, "withdraw", s, 3-source, other, error=f"conflict slot {s}")
        require(second == witness(base+present, "withdraw", s, source, accept), "decision changed")
        combined += votes[s]+second[1:]

    for label, direction, payload in (("two paired votes", source, combined[:258]),
                                      ("wrong direction", 3-source, combined)):
        invoke(tool, ("assemble", direction), base+payload, reject=True)
        refused.append(label)
    pcap = invoke(tool, ("assemble", source), base+combined)
    heads = json.loads(invoke(tool, ("check", source, pin), local+pcap))
    require((heads["initial"], heads["final"]) == (digest(initial), accept), "identities")
    path = destination/f"{source}-{mask}"
    path.mkdir()
    for name, data in {"source.txt": f"{source}\n".encode(), "roster.bin": roster, "local.bin": local,
                       "enroll.bin": enrollment, "votes.bin": combined, "boot.pcap": pcap}.items():
        (path/name).write_bytes(data)
    return dict(heads, source=source, mask=mask, withheld=next(s for s in SLOTS if s not in survivors),
                witness_successes=accepted, expected_refusals=refused)


def series(tool, destination):
    require(tool.is_absolute() and tool.is_file() and destination.is_absolute(), "paths")
    destination.mkdir(mode=0o700)
    reports = []
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as private:
            reports.append(exercise(tool, destination, source, Path(private)))
        require(not Path(private).exists(), "private directory remains")
    return dict(runs=reports, independent_operators_established=False, live_withdrawal=False)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: rehearse8.py ABSOLUTE_FOUNDING NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    print(json.dumps(series(*map(Path, sys.argv[1:])), indent=2, sort_keys=True))
