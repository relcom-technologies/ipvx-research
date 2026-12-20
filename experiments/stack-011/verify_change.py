"""Replay STACK-011 with locally authorized BOOTSTRAP-004 witness keys."""
from contextlib import closing
from functools import partial
import json
from pathlib import Path
import sys
import tempfile

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("stack-010", "bootstrap-004")]
from verify_local import assignment, bounded, need, parse, review_timed, unique
from verify_live import (EPOCH, R, S, Pins, Port, accept, digest, issuer_capture,
                         issuer_counters, registry, snapshot)
from bootstrap import validate
from link_record import encode, wrap
import rotate

BINARY = "e618fdd1425d8c9ecb70e0e992d4af38a0ff1e82bb98e88ceda7f61df76eb4d0"
EVENTS = ("closed", "unproved", "buffered", "retired", "activated", "obsolete")


def timing(r, stamps, refresh, withdrawal, switch):
    need(type(r["activation_ns"]) is int and r["activation_ns"] > 0, "activation origin")
    origin = r["activation_ns"]//1000
    ticks = [s*1000000+us-origin for s, us in stamps]
    actors, times = r["actors"], r["times"]
    source = actors[str(r["source_nft"])]
    t = (switch-EPOCH)*1000000
    need(set(actors) == {"1", "2", "3", "4"} and "rotation" not in actors[str(R)]
         and times["ack_us"] < t and source["complete_us"] <= ticks[24]+1
         and t+350000-1 <= ticks[12] <= ticks[20] <= times["refresh_us"]+1
         and t <= times["refresh_us"] < t+2000000
         and times["refresh_us"]-1 <= ticks[21] and ticks[23] >= t+1200000-1
         and ticks[26]-1 <= times["withdraw_us"] <= ticks[27]+1,
         "issuer schedule")
    for n in refresh:
        log = actors[str(n)]["rotation"]
        need(set(log) == set(EVENTS), "rotation events")
        values = [log[k] for k in EVENTS]
        need(all(type(v) is int and t <= v < 60000000 for v in values)
             and values == sorted(values) and log["closed"] <= t+350000
             and log["retired"] <= times["refresh_us"]
             and times["refresh_us"] <= log["activated"] <= t+3000000
             and source["complete_us"] <= log["obsolete"] <= times["withdraw_us"],
             "rotation times")
        # A tap is read after send. A receiver can respond before that
        # read, but only after the previous observation in this sequence.
        indices = [base+refresh.index(n) for base in (12, 15, 18, 21)]
        indices.append(24+withdrawal.index(n))
        for i, v in zip(indices, values[1:], strict=True):
            need(ticks[i-1]-1 <= v <= ticks[i+1]+1 and abs(v-ticks[i]) <= 350001,
                 "rotation tap order")
    relay = actors[str(S)]["rotation"]["activated"]
    # Activation is logged before install. Require a usable renewed
    # route through all three survivors by the installation deadline.
    need(type(source["ready_us"]) is int and t+1200000 <= relay <= source["ready_us"] <= t+3000000
         and all(actors[str(n)]["rotation"]["activated"] <= relay for n in refresh if n != S),
         "relay delay")


def wrong_group(pins, frame):
    """The same signed record must fail with the other witness set."""
    try:
        validate(pins, frame[22:-556])
    except ValueError as exc:
        need(str(exc) == "signature", "unexpected rejection")
        return
    raise ValueError("wrong witnesses accepted")


def control(old, new, founding, successor):
    # The IXB1 body and all IXU2 support bytes are identical. Only the
    # three signatures differ. Both correctly sign the same identity.
    need(len(old) == len(new) == 939 and old[:191] == new[:191] and old[-556:] == new[-556:],
         "different control payload")
    validate(founding, old[22:-556])
    wrong_group(successor, old)
    wrong_group(founding, new)


def issuer(raw_local, policy, r, boot, stages, duration, *, local):
    frames, stamps, founding, namespace, rows, traffic = issuer_capture(r, boot, stages, 30, local)
    initial, refresh, withdrawal = [members for _, members, _ in stages]
    switch = EPOCH+(9 if r["bytes"] == 8193 else 25)
    timing(r, stamps, refresh, withdrawal, switch)
    trust = r["test_trust"]
    for (stage, members, revoked), base in zip(stages, (8, 21, 27), strict=True):
        bundle = trust[stage]
        need(set(bundle) == {"registry", "record", "proofs"} and
             set(bundle["proofs"]) == {"one.lab", "two.lab"} and
             bundle["registry"] == registry(rows, revoked), "unexpected registry")
        for i, n in enumerate(members):
            frame = frames[base+i]
            need(len(frame) == 939 and frame[190] == 7 and frame[383:] == frames[8][383:]
                 and frame == encode(n, bundle),
                 "checkpoint capture")
    for frame, n in zip(frames[8:], initial+refresh*4+withdrawal*2, strict=True):
        traffic[n][2] += 1
        traffic[n][3] += len(frame)
    issuer_counters(r["bootstrap"], traffic)

    proof = frames[15][14:]
    need(len(proof) == 766 and proof[316] == 15 and proof[573] == 14, "approval masks")
    for n in initial:
        p = rotate.plan(raw_local, policy, n)
        need(p.switch == switch, "switch time")
        first = rotate.initial_view(p, frames[7+n], EPOCH)
        if n == R:
            continue
        i = refresh.index(n)
        need(frames[15+i] == wrap(n, proof), "certificate delivery")
        change = rotate.certificate(p, first, proof)
        activated = EPOCH+r["actors"][str(n)]["rotation"]["activated"]//1000000
        second = rotate.successor_view(p, first, change, frames[21+i], activated)
        successor = Pins(local.profile, 1, p.initial, change.witnesses)
        wrong_group(successor, frames[7+n])
        need(frames[12+i] == frames[18+i], "retired retry")
        control(frames[12+i], frames[21+i], founding, successor)

    # Revisiting the original group cannot authorize a withdrawal, even
    # when the old signatures cover the same valid, freshly issued state.
    anchor = Pins(local.profile, 2, second.head.identity, change.witnesses)
    now = EPOCH+duration
    with tempfile.TemporaryDirectory() as work:
        for i, n in enumerate(withdrawal):
            control(frames[24+i], frames[27+i], founding, successor)
            with closing(Port(Path(work)/str(n), anchor, provision=True)) as port:
                bundle = accept(port, n, frames[27+i], now=now, trusted=True, namespace=namespace)
                last = port.current(now=now, trusted=True)
                need(bundle == trust["withdrawal"] and switch <= last.timestamp < now, "withdrawal")
    heads = (first.head, second.head, last)
    states = [snapshot(h, trust[label]["registry"], profile=local.profile, namespace=namespace)
              for h, (label, _, _) in zip(heads, stages, strict=True)]
    return states, [h.identity.hex() for h in heads], stamps


def review(report, boot, data, local, policy):
    pins = parse(local)
    need(report["local_sha256"] == digest(local).hex() and
         local[4:56] == digest(b"STACK-010 network")+digest(b"STACK-010 registry")[:20],
         "local digest or labels")
    need(report["policy_sha256"] == digest(policy).hex(), "policy digest")
    result = review_timed(report, boot, data, local=pins, binary=BINARY,
                          rotating_issuer=partial(issuer, local, policy))
    return dict(result, profile=pins.profile.hex(), start=pins.start.hex(),
                local_sha256=report["local_sha256"], policy_sha256=report["policy_sha256"],
                rotated_devices=3, retired_controls=9)


def verify(directory, reports_only=False, local_path=None):
    """Use a separate local.bin when supplied. Always read policy.bin locally."""
    local = bounded(directory/"local.bin" if local_path is None else local_path, 312)
    policy = bounded(directory/"policy.bin", 116)
    report = json.loads(bounded(directory/"report.json", 65536), object_pairs_hook=unique)
    assignment(directory, report)
    boot = bounded(directory/"boot.pcap", 46000)
    partial_data = report["bytes"] == 1000000 and reports_only
    data = None if partial_data else bounded(directory/"transfer.pcap", 40000000)
    return review(report, boot, data, local, policy)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: verify_change.py TRIAL_DIRECTORY [LOCAL.bin]")
    try:
        result = verify(Path(sys.argv[1]), local_path=sys.argv[2] if len(sys.argv) == 3 else None)
    except (InvalidSignature, ValueError, OSError, KeyError, TypeError, IndexError, RecursionError):
        sys.exit("REJECT")
    print(json.dumps(result, indent=2))
