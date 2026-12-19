"""Reconstruct the five alternatives independently of the worker and its database."""
from collections import Counter
import json
from pathlib import Path
from struct import pack
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history16 import history, require, binary
from verify11 import digest, encode, regular
from verify15 import read_request
from steps16 import TRIALS
from data16 import audit


def clock(event, profile, relay, raw, height, block, ms, nonces):
    # This schedule has exactly four identical intervals and zero RTT.
    # Check every signed statement directly, without the worker estimator.
    q = binary(event["challenge"], 69)
    require(q[:37] == b"IQT3"+profile+bytes([relay]) and any(q[37:])
            and q[37:] not in nonces, "time challenge")
    nonces.add(q[37:])
    replies = event["replies"]
    require(type(replies) is list and len(replies) == 4, "supplier count")
    for slot, encoded in enumerate(replies, 1):
        reply = binary(encoded, 102)
        body = pack(">BB32sHH", slot, height, block, ms, ms+10)
        require(reply[:38] == body, "supplier observation")
        key = Ed25519PublicKey.from_public_bytes(raw[32*(slot-1):32*slot])
        key.verify(reply[38:], b"IPvX/BOOTSTRAP-013/time\0"+q+body)
    return dict(challenge=q.hex(), replies=replies)


def fresh(bucket, items):
    require(len(set(items)) == len(items) and bucket.isdisjoint(items), "repeated identity")
    bucket.update(items)


def replay(events, source, mode, heads, frames, clocks, seen):
    r = source+2
    ids = {h: view.checkpoint.block_hash for h, view in heads.items()}
    active_time = False
    target = installed = 2
    floor = attested = 0
    due, used, held = {}, {}, {}
    ticket = original = None
    counts, requests = Counter(), []
    require(type(events) is list, "event list")
    for event, (ms, op) in zip(events, TRIALS[mode], strict=True):
        extra = {}
        order, ticket = ticket, None
        if op.startswith("notice"):
            target = int(op[-1])
            used[target] = due[target] = 0
            raw = frames[target, r]
            extra["frame"] = (raw[:14]+b"IXN4"+raw[22:383]).hex()
            result = "RAISED"
            counts["notices"] += 1
        elif op.startswith("clock"):
            h = int(op[-1])
            extra = clock(event, heads[1].profile, r, clocks, h, ids[h], ms, seen["nonces"])
            require(ms >= floor, "time rollback")
            active_time = h == target
            if active_time:
                attested = h
            result = "ACCEPT" if active_time else "HEAD_REGRESSION"
            counts["time_rounds"] += 1
            counts["old_reports"] += int(not active_time)
        elif op == "restart":
            active_time = False
            result = "REOPENED"
            counts["restarts"] += 1
        elif op == "reserve":
            h = installed+1
            require(h <= target, "unnecessary request")
            if not active_time or attested != target:
                result = "NO_TIME"
            elif used[h] == 3:
                result = "EXHAUSTED"
            elif ms < due[h]:
                result = "WAIT"
            else:
                used[h] += 1
                due[h] = ms+10+250
                ticket = ms, h, used[h]
                result = "RESERVED"
                counts["reservations"] += 1
        elif op in ("send", "drop"):
            if order is None:
                result = "NO_RESERVATION"
            else:
                at, h, number = order
                require(at == ms and h == installed+1 and h not in held, "stale reservation")
                raw = binary(event["request"], 115)
                key = heads[target].nodes[r].signing_key
                require(read_request(bytes([r])+key+ids[h]+raw) == bytes([number]), "request number")
                if original is None:
                    original = raw
                extra.update(request=raw.hex(), response=frames[h, r].hex())
                if op == "send":
                    held[h] = extra["response"]
                result = "HELD" if op == "send" else "DROPPED"
                requests.append(dict(height=h, attempt=number, key_epoch=target-2, result=result))
                counts["queries"] += 1
                counts["withheld_answers"] += int(op == "drop")
        elif op == "retired":
            require(target == 4 and original is not None, "missing retired binding")
            try:
                read_request(bytes([r])+heads[4].nodes[r].signing_key+ids[3]+original)
            except ValueError as exc:
                require(str(exc) == "request signature", "unexpected rejection")
            else:
                raise ValueError("retired key accepted")
            result = "REJECT"
            extra["request"] = original.hex()
            counts["retired_rejections"] += 1
        elif op.startswith("install"):
            installed += 1
            require(installed == int(op[-1]) <= target, "non-contiguous installation")
            extra["frame"] = held.pop(installed)
            result = "INSTALLED" if installed == target else "HISTORY"
            counts["installs"] += 1
            counts["history_only"] += int(result == "HISTORY")
        elif op == "data":
            if active_time and installed == target == attested:
                result = event["result"]
                proof = audit(heads[installed], r, source, result)
                require(proof["relay_epoch"] == installed-2 and proof["policy"] == "POLICY_DENIED"
                        and proof["denied"] == "NO_AUTHORIZED_ROUTE", "policy")
                fresh(seen["sessions"], proof["sessions"])
                fresh(seen["packets"], [proof["packet"]])
                fresh(seen["streams"], [result["stream_id"]])
                counts["paths"] += 1
                counts["rotated_paths"] += int(installed == 4)
                counts["handshakes"] += proof["handshakes"]
                counts["data_frames"] += proof["data_frames"]
                counts["route_frames"] += proof["route_frames"]
            else:
                result = "CLOSED"
                counts["closed_checks"] += 1
        else:
            raise ValueError("unknown step")
        if active_time:
            floor = ms
        timestamp = (installed+1)*1000
        ready = active_time and installed == target == attested and timestamp <= ms < timestamp+4490
        ledger = dict(target=target, installed=installed, identity=ids[installed].hex(),
                      timestamp=timestamp, selector=0 if installed == 2 else source, floor=floor,
                      attested=attested, attested_id=ids[attested].hex() if attested else "",
                      budgets=[[h, used[h], due[h]] for h in sorted(used)])
        state = dict(guard="ACTIVE" if ready else "UNAVAILABLE", ledger=ledger,
                     interval=[ms, ms+10] if active_time else None)
        expected = dict(ms=ms, op=op, result=result, check=state, **extra)
        require(encode(event) == encode(expected), f"unexpected event {source} {mode} {ms} {op}")
        counts["events"] += 1
    require(not held and ticket is None, "unfinished alternative")
    return dict(source=source, relay=r, mode=mode, requests=requests, totals=dict(counts),
                final_guard=state["guard"], installed=installed, target=target)


def identities():
    return {name: set() for name in ("keys", "profiles", "sessions", "packets", "streams", "nonces")}


def verify(root, fourth, seen):
    require(root.is_dir() and not root.is_symlink(), "evidence directory")
    sums, profiles, paths, totals = {}, [], [], Counter()

    def read(name):
        raw = regular(root/name, 256*1024)
        doc = json.loads(raw)
        require(encode(doc) == raw, "record encoding")
        sums[name] = digest(raw)
        return doc

    for source in (1, 2):
        doc = read(f"chain-{source}.json")
        heads, frames, clocks = history(doc, source, fourth, seen["keys"])
        profile = heads[1].profile.hex()
        fresh(seen["profiles"], [profile])
        profiles.append(profile)
        for mode in TRIALS:
            path = replay(read(f"{source}-{mode}.json"), source, mode, heads, frames, clocks, seen)
            paths.append(path)
            totals.update(path["totals"])
    require({f.name for f in root.iterdir()} == sums.keys(), "file list")
    require(all(digest(regular(root/name, 256*1024)) == h for name, h in sums.items()), "file changed")
    return dict(trials=paths, totals=dict(totals), profiles=profiles, sha256=sums,
                independent_operators=False, physical_links=False, measured_latency=False,
                public_replay_proves_process_exit=False, public_replay_decrypts=False)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify16.py EVIDENCE_DIRECTORY ABS_FOURTH_READER")
    sys.stdout.buffer.write(encode(verify(Path(sys.argv[1]), Path(sys.argv[2]), identities())))
