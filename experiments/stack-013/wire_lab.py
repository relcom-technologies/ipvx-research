"""Private veth supervisor for STACK-013. Only the child handles test keys."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import select
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stack-002")]
from ethernet import inspect_capture, stats
from links import PAIRS, channel, check, check_no_ip, isolated_links, name
from network import S

ORDER = ("install-before", "install-after", "conflict-before", "conflict-after",
         "same-head", "missing", "expired", "limit", "late")


def quiet(sockets):
    check(not select.select(sockets, [], [], 0.02)[0], "extra Ethernet data")


def measure(worker, case, sockets, program):
    quiet(sockets)
    check_no_ip()
    before = stats()
    fds = tuple(sock.fileno() for sock in sockets)
    child = [sys.executable, "-I", "-B", program, worker, case, *map(str, fds)]
    data = subprocess.check_output(child, env={}, pass_fds=fds, timeout=15)
    quiet(sockets)
    check_no_ip()
    after = stats()
    reply = json.loads(data)
    path = Path(case+".pcap")
    profile = bytes.fromhex(reply["profile"])
    kinds, size = inspect_capture(path, profile)
    rows = reply["frames"]
    check(sum(kinds.values()) == len(rows) and sum(r[2] for r in rows) == size, "C totals")
    delta = {name(*p): [x-y for x, y in zip(after[p], before[p], strict=True)] for p in PAIRS}
    for a, b in PAIRS:
        tx = [n for x, y, n in rows if (x, y) == (a, b)]
        rx = [n for x, y, n in rows if (x, y) == (b, a)]
        check(delta[name(a, b)] == [len(tx), sum(tx), len(rx), sum(rx), 0, 0], "kernel counters")
    return profile.hex(), dict(decisions=reply["decisions"], sha256=sha256(path.read_bytes()).hexdigest(),
                               frames=len(rows), octets=size, link_deltas=delta, c99_kinds=dict(kinds))


def run(worker, *, order=ORDER, program=HERE/"wire_peer.py", validate=None):
    check(worker in ("python", "go") and Path.cwd() == Path("/tmp"), "test context")
    port = (HERE.parent/"bootstrap-006"/"recovery_worker.py" if worker == "python"
            else Path("/usr/local/bin/portlab"))
    report = dict(worker=worker, port_sha256=sha256(port.read_bytes()).hexdigest(), cases={},
                  independent_operators=False, live_finality=False)
    with isolated_links(), ExitStack() as stack:
        sockets = [stack.enter_context(channel(*p)) for p in PAIRS if S in p]
        sockets.extend(stack.enter_context(channel(*p)) for p in PAIRS)
        for case in order:
            print(worker, case, file=sys.stderr, flush=True)
            profile, result = measure(worker, case, sockets, program)
            if validate is not None:
                validate(case, result["decisions"])
            check(profile == report.setdefault("profile", profile), "mixed profiles")
            report["cases"][case] = result
            with Path("progress.jsonl").open("a") as out:
                print(json.dumps({case: result}, sort_keys=True), file=out)
    report.update(links_removed=True, no_ip=True)
    with Path("report.json").open("x") as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)


if __name__ == "__main__":
    check(len(sys.argv) == 2, "one port implementation required")
    run(sys.argv[1])
