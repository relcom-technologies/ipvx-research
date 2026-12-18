"""Local python baseline for the frozen inputs. Uses no oracle or report."""
from contextlib import ExitStack, closing
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-002"), str(HERE.parent/"interop-001")]
from kit import encode, load
from verify_boot import records
from link_record import PROFILE, PEERS, WITHDRAW, accept, question, registration
from bootstrap import Pins, Port, require
from network import START, REGISTRY


def verify(case, *, profile=PROFILE, start=START, namespace=REGISTRY):
    now, trusted, src = case["now"], case["trusted"], case["source"]
    require(type(src) is int and src in (1, 2) and len(case["devices"]) == 4, "scope")
    frames, _ = records(bytes.fromhex(case["pcap"]), 15)
    pins = Pins(profile, 0, start, tuple(map(bytes.fromhex, case["witnesses"])))
    nonces, rows = set(), []
    for i, n in enumerate(PEERS):
        query, reply = frames[2*i:2*i+2]
        nonce = question(n, query, expected_profile=profile)[-32:]
        require(nonce not in nonces, "repeated challenge")
        nonces.add(nonce)
        rows.append(registration(n, query, bytes.fromhex(case["devices"][i]), reply,
                                 expected_profile=profile))
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        ports = {n: stack.enter_context(closing(Port(Path(work)/str(n), pins, provision=True))) for n in PEERS}
        heads = {}
        for i, n in enumerate((*PEERS, 4, 3-src, src)):
            height = 1 if i < 4 else 2
            bundle = accept(ports[n], n, frames[i+8], now=now, trusted=trusted, namespace=namespace)
            state = bundle["registry"]
            require(state["registrations"] == rows and
                    state["withdrawn"] == WITHDRAW[0 if height == 1 else src], "unexpected state")
            head = ports[n].current(now=now, trusted=trusted)
            require(head.height == height and heads.setdefault(height, head.identity) == head.identity, "fork")
    return heads[1].hex(), heads[2].hex()


def answer(case):
    try:
        initial, final = verify(case)
        return dict(id=case["id"], code="ACCEPT", initial=initial, final=final)
    except (ValueError, InvalidSignature):
        return dict(id=case["id"], code="REJECT", initial="", final="")


def run():
    path = HERE/"cases.json"
    cases = load(path)["cases"]
    return dict(request_sha256=sha256(path.read_bytes()).hexdigest(), answers=[answer(case) for case in cases])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: read_boot.py NEW_OUTPUT_FILE")
    response = run()
    with Path(sys.argv[1]).open("xb") as output:
        output.write(encode(response))
