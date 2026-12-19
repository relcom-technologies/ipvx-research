"""Compare adapters on signed endpoint route selection. No sender keys needed."""
from contextlib import ExitStack, closing
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify11 import chain, path, digest, regular, encode
from frames11 import EPOCH, Core, Journal, Reject, mac, rule, view, require, choose, _setup
from ticks11 import seconds


def check(initial, setup, raw, start, adapter):
    # Recreate all three public BCP contexts so every input has its own floors.
    with ExitStack() as stack:
        peers = {n: Core(initial.profile, n, mac(n), view(initial, initial),
                         stack.enter_context(closing(Journal()))) for n in (1, 2, 3)}
        _setup(peers, 1, 3, 2, setup)
        endpoint = peers[1]

        def clock(ms):
            return dict(now=EPOCH+ms//1000, monotonic=adapter(ms), clock_trusted=True)

        renewal = endpoint.receive(raw, **clock(start))
        f = renewal.frame.fields
        require(renewal.action == "CACHE_ROUTE" and f["path"] == (3, 2)
                and f["issued"] == EPOCH+3 and f["expires"] == EPOCH+33, "renewal")
        answers = []
        for elapsed in (4999, 5000, 5001):
            try:
                chosen = choose(endpoint, destination=2, connection=(rule(1, 2), 1),
                                traffic=0, size=48, up={3: {f["session"]}}, **clock(start+elapsed))
            except Reject as err:
                require(err.code == "NO_AUTHORIZED_ROUTE", "unexpected rejection")
                answers.append(False)
            else:
                require(chosen.nodes == (1, 3, 2) and chosen.session == f["session"], "wrong route")
                answers.append(True)
        return answers


def compare():
    root = HERE/"evidence"
    heads, frames = chain(json.loads(regular(root/"chain-1.json", 65536)), 1, set())
    doc = json.loads(regular(root/"1-3-continuous.json", 512*1024))
    path(doc, 1, 3, "continuous", heads, frames)
    setup = doc["path"]["setup"]
    route = bytes.fromhex(doc["path"]["renewals"][0]["output"])
    rows = []
    for name, adapter in (("division", lambda ms: ms/1000), ("binary20", seconds)):
        counts = [0, 0, 0]
        differences = []
        for start in range(4000, 5000):
            answers = check(heads[1], setup, route, start, adapter)
            for i, available in enumerate(answers):
                counts[i] += int(available)
            if answers != [True, True, False]:
                differences.append(dict(start_ms=start, available=answers))
        rows.append(dict(adapter=name, available=counts, differences=differences))
    return dict(first_ms=4000, last_ms=4999, age_ms=[4999, 5000, 5001], results=rows,
                route_sha256=digest(route), physical_clock_measured=False)


if __name__ == "__main__":
    result = compare()
    sys.stdout.buffer.write(encode(result))
    sys.exit(int(bool(result["results"][1]["differences"])))
