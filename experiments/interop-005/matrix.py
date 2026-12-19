"""INTEROP-005 input generator. Only the public INTEROP-004 request is needed."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack


INPUT = Path(__file__).resolve().parents[1] / "interop-004" / "cases.json"
INPUT_SHA256 = "2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df"


def _start(seed):
    binding = b"".join(sha256(bytes.fromhex(seed[k])).digest()
                       for k in ("local", "policy", "old"))
    return sha256(b"IPvX/BOOTSTRAP-006/start\0" + pack(">B", seed["slot"]) +
                  binding + pack(">Q", seed["commissioned"])).hexdigest()


def _step(entry):
    # The source records the issuance time. A delivery attempt can change
    # checked and stop without changing the source record.
    h = sha256(b"IPvX/BOOTSTRAP-006/step\0")
    h.update(bytes.fromhex(entry["tail"]))
    h.update(pack(">QQ", entry["seq"], entry["now"]))
    for field in ("proof", "successor"):
        data = bytes.fromhex(entry[field])
        h.update(pack(">H", len(data)))
        h.update(data)
    return h.hexdigest()


def _command(op, seq, tail, now, *, proof="", successor="", trusted=True):
    return dict(op=op, seq=seq, tail=tail, now=now, checked=now,
                trusted=trusted, proof=proof, successor=successor, stop="")


def _sessions(seed, scenario, proof, state, other, invalid):
    # Offsets below are relative to the operator's scheduled switch.
    t = int.from_bytes(bytes.fromhex(seed["policy"])[76:84], "big")
    begin = _command("commission", 0, "", seed["commissioned"])
    tails = [_start(seed)]

    def append(offset, **evidence):
        entry = _command("apply", len(tails), tails[-1], t + offset, **evidence)
        tails.append(_step(entry))
        return entry

    def probe(n, offset, trusted=True):
        return _command("probe", n, tails[n], t + offset, trusted=trusted)

    def deliver(entry, offset, **changes):
        return dict(entry, checked=t + offset, **changes)

    first = append(0, proof=proof)
    if scenario in (1, 2):
        second = append(1, successor=state)
        third = append(2, proof=other)
        # Present the future cursor before commit and the stale one after.
        before = scenario == 1
        start = [begin, probe(0, -1), first, second, probe(2, 1),
                 dict(third, stop="before" if before else "after")]
        retry = [probe(3 if before else 2, 3), deliver(third, 3),
                 deliver(third, 4), probe(3, 4)]
        last = [probe(3, 5)] if before else [append(5, successor=state), probe(4, 5)]
        return [start, retry, last]

    if scenario == 3:
        # Retry after a newer probe. Separately change the signed input
        # and the issuance time under the same sequence number.
        second = append(2, successor=state)
        return [[begin, first, probe(1, 4)],
                [deliver(first, 1), deliver(first, 5, proof=other),
                 deliver(first, 5, now=t + 1), probe(1, 4),
                 deliver(second, 4), probe(2, 4)],
                [probe(2, 1801), deliver(second, 1802), probe(2, 1802)]]

    if scenario == 4:
        # The out-of-order attempt is not part of the issued chain.
        # Queue two observations, then vary clock trust and delivery order.
        gap = _command("apply", 2, tails[1], t + 1, successor=state)
        second = append(2, proof=invalid)
        third = append(3, successor=state)
        return [[begin, gap, probe(0, 0), first, deliver(second, 5)],
                [probe(2, 4), probe(2, 5), deliver(third, 6, trusted=False),
                 deliver(third, 4), probe(2, 7, trusted=False),
                 deliver(third, 6), probe(3, 6)]]

    # Interruption at the inclusive installation deadline. Preserve the
    # queued time on retry and independently check the later signed lifetime.
    second = append(120, successor=state)
    if scenario == 5:
        return [[begin, first, dict(second, stop="before")],
                [probe(2, 121), deliver(second, 121),
                 deliver(second, 122), probe(2, 122)],
                [probe(2, 1801)]]
    if scenario == 6:
        return [[begin, first, dict(second, stop="after")],
                [probe(1, 121), deliver(second, 121), probe(2, 121)],
                [probe(2, 1801), deliver(second, 1802), probe(2, 1802)]]
    raise ValueError("unknown scenario")


def request():
    raw = INPUT.read_bytes()
    if sha256(raw).hexdigest() != INPUT_SHA256:
        raise ValueError("unexpected INTEROP-004 inputs")
    histories = json.loads(raw)["cases"]
    cases = []
    for base in range(0, 40, 10):
        # BOOTSTRAP-006 uses histories 2, 6 and 4 within each block.
        origin = histories[base + 1]
        proof = origin["events"][1]["proof"]
        state = origin["events"][0]["successor"]
        other = histories[base + 5]["events"][1]["proof"]
        invalid = histories[base + 3]["events"][1]["proof"]
        for scenario in range(1, 7):
            seed = {k: origin[k] for k in ("id", "slot", "local", "policy", "old", "commissioned")}
            sessions = _sessions(seed, scenario, proof, state, other, invalid)
            cases.append(dict(id=len(cases) + 1, seed=seed, sessions=sessions))
    return {"cases": cases}
