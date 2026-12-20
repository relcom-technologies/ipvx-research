"""Cross-connect the two project router processes through the public queue."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import signal
import subprocess
import sys
from shutil import which
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from router_port import view


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def send(p, value):
    data = json.dumps(value, separators=(",", ":")).encode()+b"\n"
    check(p.stdin.write(data) == len(data), "short write")
    p.stdin.flush()


def receive(p):
    data = p.stdout.readline(32769)
    check(0 < len(data) <= 32768 and data.endswith(b"\n"), "child response")
    return json.loads(data)


def close_process(p):
    if p.poll() is None:
        p.kill()
    p.wait(timeout=10)
    p.stdin.close()
    p.stdout.close()


def run(mode, js, path, task, queue, binary, *, wasm=None):
    """Both participants are trusted project code. Do not supply a contributor binary."""
    def expired(signum, frame):
        raise TimeoutError("mixed router trial")

    with ExitStack() as stack:
        previous = signal.signal(signal.SIGALRM, expired)
        stack.callback(signal.signal, signal.SIGALRM, previous)
        signal.alarm(120)
        stack.callback(signal.alarm, 0)

        def spawn(command, **kw):
            p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kw)
            stack.callback(close_process, p)
            return p

        q = spawn([sys.executable, "-I", "-B", queue, "run", mode, "pair", path])
        first = receive(q)
        nodes = [7, 13]
        profile = json.loads((task/"registry.json").read_bytes())["profile"]
        check(first == {"schema": "IPvX/ROUTE-009/port/1", "nodes": nodes,
                        "profile": profile}, "queue preface")
        node = which("node")
        check(node is not None, "Node.js required")
        check(js in nodes or (wasm is not None and js == "pair"), "router assignment")
        workers = set(nodes) if js == "pair" else {js}
        extra = [] if wasm is None else [wasm.resolve(strict=True)]
        rooms = {n: stack.enter_context(tempfile.TemporaryDirectory()) for n in nodes}
        processes, keys, killed, idle = {}, {}, {}, {}

        def launch(n):
            if n in workers:
                phase = "resume" if n in killed else "initial"
                p = spawn([node, HERE/"router-js/worker.mjs", task, str(n), phase, *extra],
                          cwd=rooms[n], env={})
                public = receive(p)
            else:
                left, right = {7: (4, 13), 13: (7, 19)}[n]
                p = spawn([binary, "-test.run=^TestRouteNineChild$"], cwd=rooms[n],
                          env={"IPVX_ROUTE_NINE_CHILD": "1"})
                send(p, {"Wiring": {"Node": n, "Left": [left], "Right": [right]}, "Restart": n in killed})
                registration = receive(p)
                check(p.pid == registration["PID"], "Go process registration")
                public = registration["Public"]
            check(p.pid != killed.get(n), "repeated process ID")
            if n in keys:
                check(public == keys[n], "changed public registration")
            keys[n], processes[n] = public, p

        for n in nodes:
            launch(n)
        send(q, keys)
        roster = receive(q)
        check(len(roster) == 42 and all(roster[n-1] == keys[n] for n in nodes), "unexpected roster")
        checkpoint = view(roster).packet.checkpoint.encode().hex()
        while True:
            event = receive(q)
            if event.get("done") is True:
                answer = event
                break
            n, op = event["node"], event["op"]
            check(n in nodes, "unknown router")
            if op == "halt":
                check(idle[n] and n not in killed and event["us"] == 13_600_000, "unexpected halt")
                p = processes.pop(n)
                p.kill()
                check(p.wait(timeout=5) == -signal.SIGKILL and not p.stdout.read(1), "unconfirmed exit")
                killed[n] = p.pid
                send(q, True)
                continue
            if n not in processes:
                check(n in killed and op == "boot" and event["us"] == 20_100_500, "wrong restart")
                launch(n)
            p = processes[n]
            if n in workers:
                send(p, {"event": event, "roster": roster, "checkpoint": checkpoint}
                     if op == "boot" else event)
                observation = receive(p)
                result = observation["reply"]
                idle[n] = observation["idle"] and result["Ready"]
            else:
                send(p, {"Event": event, "Roster": roster if op == "boot" else None})
                observation = receive(p)
                result = observation["Result"]
                idle[n] = observation["Idle"] and result["Ready"]
            send(q, result)
        check(sorted(processes) == nodes and sorted(killed) == answer["restored"], "missing restart")
        q.stdin.close()
        check(q.stdout.read(1) == b"" and q.wait(timeout=5) == 0, "queue exit")
        for n, p in processes.items():
            check(idle[n], "router busy at finish")
            p.stdin.close()
            check(p.stdout.read(20) == (b"" if n in workers else b"PASS\n")
                  and p.wait(timeout=5) == 0, "unclean router exit")
        check(sha256(path.read_bytes()).hexdigest() == answer["evidence"], "wrong evidence digest")
        return answer, sorted(killed)
