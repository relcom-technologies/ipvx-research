"""Reproduce the public INTEROP-004 input and score it using the SQLite port."""
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/d) for d in ("bootstrap-004", "interop-001")]
from generate import EPOCH, flip, transition
from kit import encode
from store import provision, observe

SWITCH = EPOCH+9


def step(offset, proof=b"", successor=b"", *, trusted=True, restart=False):
    return dict(now=SWITCH+offset, trusted=trusted, restart=restart,
                proof=proof.hex(), successor=successor.hex())


def histories(slot):
    base = transition(slot, delay=9, masks=(7, 7, 15, 14))
    other = transition(slot, delay=9, masks=(7, 7, 15, 14), second=dict(serial=2))
    same = transition(slot, delay=9, masks=(7, 15, 11, 15))
    old = base["old"]
    cert, state = base["certificate"], base["next"]
    alt, retry = same["certificate"], same["next"]
    fork = other["certificate"]
    assert other["policy"] == same["policy"] == base["policy"]
    assert other["final"] != same["final"] == base["final"]
    assignments = (
        # The switch stops the old head without any network input.
        [step(-9), step(-1, cert, state), step(-1, restart=True), step(0),
         step(1, restart=True), step(120), step(121, restart=True)],
        # A frame without a certificate is not retained for later use.
        [step(0, successor=state), step(1, cert), step(2, restart=True),
         step(120, successor=state), step(121, restart=True)],
        # The deadline does not slide when a certificate is repeated.
        [step(0, cert), step(119, alt, restart=True), step(120),
         step(121, successor=state, restart=True), step(120, cert, state), step(122)],
        # Bad signatures cannot cause conflict. Trusted time still counts.
        [step(1, cert), step(5, flip(fork, 572)), step(4, successor=state, restart=True),
         step(5, flip(fork, -1)), step(6, successor=state), step(7, restart=True)],
        [step(130, cert, state, trusted=False), step(0, cert, state, restart=True),
         step(2, trusted=False), step(1), step(0, restart=True), step(2)],
        # A conflicting target is significant even without its state frame.
        [step(0, cert), step(1, fork, restart=True), step(2, cert, state),
         step(3, restart=True), step(4, successor=other["next"])],
        [step(0, cert, state), step(1, alt, retry, restart=True),
         step(2, fork), step(3, restart=True), step(4, cert, state)],
        # Invalid support is retriable and cannot replace a stored decision.
        [step(0, cert, old), step(1, successor=flip(state, -1), restart=True),
         step(2, successor=other["next"]), step(3, successor=retry),
         step(4, successor=old), step(5, restart=True)],
        # Equal signed bodies with different signature subsets.
        [step(0, alt), step(1, cert, restart=True), step(2, alt, state),
         step(3, successor=retry, restart=True), step(121), step(1801, restart=True)],
        # A partial certificate does not reserve the transition.
        [step(0, cert[:-1], state), step(1, restart=True), step(2, alt, state[:-1]),
         step(3, restart=True), step(4, successor=state), step(5, cert, state, restart=True)],
    )
    for events in assignments:
        yield dict(slot=slot, local=base["local"].hex(), policy=base["policy"].hex(),
                   old=old.hex(), commissioned=EPOCH, events=events)


def request():
    rows = [case for slot in range(1, 5) for case in histories(slot)]
    return dict(cases=[dict(id=i, **row) for i, row in enumerate(rows, 1)])


def binary(text):
    raw = bytes.fromhex(text)
    if raw.hex() != text:
        raise ValueError("noncanonical hex")
    return raw


def replay(row, *, allow_failed_commission=False):
    with tempfile.TemporaryDirectory() as work:
        try:
            args = (Path(work)/"state.db", binary(row["local"]), binary(row["policy"]), row["slot"])
            provision(*args, binary(row["old"]), now=row["commissioned"], trusted=True)
        except ValueError:
            if not allow_failed_commission:
                raise
            return dict(id=row["id"], steps=[dict(code="REJECT", head="") for _ in row["events"]])
        steps = []
        for event in row["events"]:
            # observe reopens on every call, even without a restart flag.
            try:
                result = observe(*args, now=event["now"], trusted=event["trusted"],
                                 proof=binary(event["proof"]) or None,
                                 successor=binary(event["successor"]) or None)
            except ValueError:
                steps.append(dict(code="REJECT", head=""))
            else:
                steps.append(dict(code=result.status, head=result.identity.hex()))
    return dict(id=row["id"], steps=steps)


def answer(data):
    return dict(request_sha256=sha256(encode(data)).hexdigest(),
                answers=[replay(row) for row in data["cases"]])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: histories.py NEW_DIRECTORY")
    out = Path(sys.argv[1])
    out.mkdir()
    data = request()
    for name, value in (("cases", data), ("oracle", answer(data))):
        raw = encode(value)
        print(name, len(raw), sha256(raw).hexdigest())
        (out/(name+".json")).write_bytes(raw)
