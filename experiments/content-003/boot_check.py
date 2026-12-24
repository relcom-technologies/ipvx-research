"""Verify the CONTENT-003 enrollment and handover capture in isolation."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parent.parent
_saved_path = sys.path[:]
try:
    sys.path[:0] = [str(ROOT/name) for name in ("bootstrap-002", "bootstrap-004", "interop-004")]
    from boot_links import device, devices
    from check_port import DIGEST
    from link_record import keys, question, registration, wrap
    from network import A, B, S, NameFailure
    from rotate import certificate, initial_view, plan, require, successor_view
    from verify_boot import records
finally:
    sys.path[:] = _saved_path


def _check_slot(n, row, batch, nonces, bad):
    require((row["id"], row["slot"]) == (10*(n-1)+2, n), "fixture slot")
    p = plan(bytes.fromhex(row["local"]), bytes.fromhex(row["policy"]), n)
    invitation, reply, old, approval, update = batch
    nonce = question(n, invitation, expected_profile=p.local.profile)[-32:]
    require(nonce not in nonces, "repeated challenge")
    nonces.add(nonce)
    try:
        pair = registration(n, invitation, p.local.devices[n-1], reply, expected_profile=p.local.profile)
    except InvalidSignature as exc:
        raise ValueError("enrollment signature") from exc

    require(old == bytes.fromhex(row["old"]), "initial frame")
    first = initial_view(p, old, row["commissioned"])
    require(keys(pair) == first.roster[n-1], "enrollment roster")
    proof = bytes.fromhex(row["events"][1]["proof"])
    require(approval == wrap(n, proof), "certificate frame")
    change = certificate(p, first, proof)
    expected = bytes.fromhex(row["events"][0]["successor"])
    if bad:
        # Only the last sibling byte in the two.lab proof may differ.
        require(update == expected[:-1]+bytes([expected[-1] ^ 1]), "wrong corruption")
        successor_view(p, first, change, expected, p.switch+1)
        try:
            successor_view(p, first, change, update, p.switch+1)
        except NameFailure as exc:
            require(exc.code == "ROOT_MISMATCH", "unexpected name error")
        else:
            raise ValueError("corrupt proof accepted")
    else:
        require(update == expected, "successor frame")
        successor_view(p, first, change, update, p.switch+1)
    return p, first, change


def verify_bootstrap(raw: bytes, case: str) -> dict:
    require(type(raw) is bytes and case in ("page", "cut", "bad"), "capture or case")
    slots = (A, B) if case == "bad" else (A, B, S)
    frames, stamps = records(raw, 5*len(slots)+int(case == "cut"))
    times = [sec*1000000+us for sec, us in stamps]
    require(all(x < y for x, y in zip(times, times[1:])), "capture time")
    source = (ROOT/"interop-004"/"cases.json").read_bytes()
    require(sha256(source).hexdigest() == DIGEST, "fixture digest")
    rows = json.loads(source)["cases"]
    nonces = set()
    counts = {name: [0]*6 for name, _ in devices()}

    def count(n, frame, reply=False):
        tx, rx = counts[device(n, not reply)], counts[device(n, reply)]
        tx[0] += 1
        tx[1] += len(frame)
        rx[2] += 1
        rx[3] += len(frame)

    for i, n in enumerate(slots):
        batch = frames[5*i:5*i+5]
        p, first, change = _check_slot(n, rows[10*(n-1)+1], batch, nonces, case == "bad" and n == B)
        for j, frame in enumerate(batch):
            count(n, frame, reply=j == 1)
    if case == "cut":
        # S received the last complete batch. Check both groups' approvals
        # of a distinct target for that same slot, policy and predecessor.
        other = rows[35]
        require((other["id"], other["slot"]) == (36, S), "conflict fixture")
        fork = bytes.fromhex(other["events"][1]["proof"])
        require(frames[-1] == wrap(S, fork), "conflict frame")
        alternate = certificate(p, first, fork)
        require(alternate.witnesses == change.witnesses and alternate.final != change.final,
                "no signed conflict")
        count(S, frames[-1])
    return dict(sha256=sha256(raw).hexdigest(), frames=len(frames), octets=sum(map(len, frames)),
                link_deltas=counts, first_us=times[0], last_us=times[-1])
