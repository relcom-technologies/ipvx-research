"""ROUTE-009 Python participant for a normal handshake with a Go neighbour."""
from contextlib import closing
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from node9 import Router
from profile8 import HERE8, check, elapsed
from bcp.journal import Journal
import worker


def read_value(limit):
    line = sys.stdin.buffer.readline(limit + 1)
    check(0 < len(line) <= limit and line.endswith(b"\n"), "invalid input envelope")
    return json.loads(line)


def send_value(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


class PipePort:
    def send(self, raw):
        send_value({"frame": raw.hex()})
        return len(raw)

    def recvfrom(self, limit):
        raw = bytes.fromhex(read_value(limit * 2 + 32)["frame"])
        check(14 <= len(raw) <= limit, "frame length")
        return raw, ("r3p1", 0x88b5, int(raw[0] == 255))


def run(initiator):
    keys = worker.Ed25519PrivateKey.generate(), worker.X25519PrivateKey.generate()
    roster = json.loads((HERE8 / "evidence/answer/bootstrap.json").read_bytes())["roster"]
    roster[0] = read_value(256)
    roster[2] = worker.public_keys(*keys)
    port = PipePort()
    with closing(Journal()) as journal, patch.object(worker, "clock", return_value=3_000_000):
        node = Router(3, keys, {1: port}, dict(roster=roster, origin=0, restart=False), journal)
        node.boot(0)
        send_value({"roster": roster})
        if initiator == "python":
            node.hello(1)
        while 1 not in node.sessions:
            node.rx(1)
        session = node.sessions[1]
        send_value({"session": session.hex()})

        # This one-link exercise ends at the ordinary route admission boundary.
        # The 42-node model separately checks forwarding and export.
        raw, _ = port.recvfrom(1514)
        result = node.receive_from(1, raw, **elapsed(node.us()))
        check(result.action == "CACHE_ROUTE" and result.frame.fields["session"] == session and
              result.frame.fields["path"] == (1,) and result.frame.fields["sequence"] == 1,
              "wrong return route")
        cached = node.core.routes(**elapsed(node.us()))
        check(len(cached) == 1 and cached[0].encode() == result.frame.encode(), "route not cached")
        send_value({"action": result.action, "session": session.hex()})


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in ("python", "go"), "expected initiator")
    run(sys.argv[1])
