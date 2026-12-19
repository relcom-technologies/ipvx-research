"""Local peer for the mixed Go and Python experiment. Public fixture keys only."""
from contextlib import ExitStack
from itertools import product
import json
from pathlib import Path
from secrets import token_bytes
import socket
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/bcp")]
from fixtures import FIXTURE, MONO, NOW, PROFILE, core_for, encryption, signing
from bcp import build
from bcp.wire import decode_ethernet, digest, ethernet

LANG = ("go", "python")
SIZES = (1, 128, 568)


def require(ok):
    if not ok:
        raise ValueError("unexpected mixed-language result")


def actors(stack):
    result = {}
    for nft in (1, 2, 3):
        node = core_for({"receiver_nft": nft, "assumptions": {}})
        stack.callback(node.journal.close)
        result[nft] = node
    return result


def session(endpoint):
    return bytes.fromhex(FIXTURE["sessions"][endpoint-1]["session_id_hex"])


def originate(nodes, source, plain, message, checksum=None):
    dst = 3-source
    route = (source, 3, dst)
    state = nodes[source].state.packet
    policy = next(c for c in state.connections.values()
                  if (c.source, c.destination) == (source, dst))
    edges = tuple((e.rule, e.version) for a, b in zip(route, route[1:])
                  for e in state.edges.values() if (e.source, e.destination) == (a, b))
    kind = 5 if source == 1 else 6
    frame = build.packet(PROFILE, kind, state.checkpoint, state.nodes[source],
                         state.nodes[dst], policy, message, token_bytes(32), plain, route,
                         edges, session(source), 1, 0, signing(source), signing(source),
                         encryption(dst).public_key(), issued=NOW, expires=NOW+60,
                         request_hash=checksum)
    return ethernet(nodes[3].local_mac, nodes[source].local_mac, frame.encode())


def receive(nodes, nft, raw):
    d = nodes[nft].receive(raw, now=NOW, monotonic=MONO, clock_trusted=True)
    require(d.action == ("FORWARD" if nft == 3 else "DELIVER"))
    require((d.plaintext is None) == (nft == 3))
    return d


def relay(nodes, raw):
    first = receive(nodes, 3, raw).frame
    dst = first.fields["destination"]
    second = build.rewrap(first, session(dst), 1, 1, signing(3))
    return ethernet(nodes[dst].local_mac, nodes[3].local_mac, second.encode())


def read():
    line = sys.stdin.buffer.readline(3030)
    require(line.endswith(b"\n") and 28 <= len(line)-1 <= 3028)
    return bytes.fromhex(line[:-1].decode("ascii"))


def send(raw):
    print(raw.hex(), flush=True)


def exchange(nodes, sender, router, size):
    require(sender in LANG and router in LANG and size in SIZES)
    if sender == "python":
        data, msg = token_bytes(size), token_bytes(32)
        h = digest(data)
        nodes[1].journal.remember_request(1, 2, msg, h, data)
        send(originate(nodes, 1, data, msg))
    if router == "python":
        send(relay(nodes, read()))
    if sender == "go":
        d = receive(nodes, 2, read())
        require(len(d.plaintext) == size and d.disposition == "NEW")
        h, msg = digest(d.plaintext), d.frame.fields["message"]
        send(originate(nodes, 2, build.receipt_plaintext(1, msg, h, 2, h), msg, h))
    if router == "python":
        send(relay(nodes, read()))
    if sender == "python":
        result = receive(nodes, 1, read())
        require(result.disposition == "RECEIPT")
        require(result.plaintext == build.receipt_plaintext(1, msg, h, 2, h))
        send(h)


def replay(path):
    with path.open("rb") as f:
        raw = f.read(150001)
    require(len(raw) <= 150000)
    rows = json.loads(raw)
    seen, messages = set(), set()
    for row, (sender, router, size) in zip(rows, product(LANG, LANG, SIZES), strict=True):
        require((row["sender"], row["relay"], row["bytes"]) == (sender, router, size))
        with ExitStack() as stack:
            nodes = actors(stack)
            a, b, c, d = (bytes.fromhex(x) for x in row["frames"])
            require(all(len(x) <= 1514 for x in (a, b, c, d)))
            for first, last, kind in ((a, b, 5), (c, d, 6)):
                f = receive(nodes, 3, first).frame
                tail = decode_ethernet(last, PROFILE)[2]
                require(f.kind == tail.kind == kind and f.fields["sequence"] == tail.fields["sequence"] == 1)
                require(f.fields["immutable"] == tail.fields["immutable"])
                require(f.fields["packet"] not in seen)
                seen.add(f.fields["packet"])
            delivery = receive(nodes, 2, b)
            data = delivery.plaintext
            h, msg = digest(data), delivery.frame.fields["message"]
            require(len(data) == size and h.hex() == row["sha256"] and delivery.disposition == "NEW")
            require(msg not in messages)
            messages.add(msg)
            nodes[1].journal.remember_request(1, 2, msg, h, data)
            result = receive(nodes, 1, d)
            require(result.disposition == "RECEIPT" and result.plaintext == build.receipt_plaintext(1, msg, h, 2, h))
    require(len(messages) == 12 and len(seen) == 24)
    return dict(transactions=len(messages), packets=len(seen), frames=2*len(seen))


if __name__ == "__main__":
    with patch.object(socket, "socket", side_effect=AssertionError("network forbidden")), ExitStack() as stack:
        if len(sys.argv) == 3 and sys.argv[1] == "replay":
            print(json.dumps(replay(Path(sys.argv[2]))))
        else:
            _, sender, router, size = sys.argv
            exchange(actors(stack), sender, router, int(size))
