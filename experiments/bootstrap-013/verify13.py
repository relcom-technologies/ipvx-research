"""Reconstruct decisions from signed updates, signed rounds and BCP packets."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-012"), str(HERE.parent/"bootstrap-011")]
from chain12 import chain
from verify11 import binary as decode, digest, encode, frames11, regular, require
from replay13 import Replay, check_replies
from steps13 import ISSUES, REFRESH, STEPS, observations

LIMIT = 512*1024
REJECTED = {3501, 3502, 3503, 3504, 6400, 6500}
COLD = {3500, 9001, 13001}


def verify_path(doc, source, relay, heads, frames, times, selectors, rounds):
    require(doc.keys() == {"events", "path"}, "report shape")
    log, events = doc["path"], doc["events"]
    require(type(log) is dict and log["source"] == source and log["relay"] == relay
            and log["initial_update"] == frames[1, relay].hex(), "initial registration")
    require(type(events) is list and len(events) == len(STEPS), "event count")
    probes, renewals = log["probes"], log["renewals"]
    require(type(probes) is list and type(renewals) is list, "packet ledgers")
    heights, refresh = [], []
    counts, decisions, after = Counter(), Counter(), Counter()
    identity = {h: s.checkpoint.block_hash for h, s in heads.items()}
    at = {ms: h for h, ms in times.items()}
    if relay == 4:
        at[13003], at[13004] = at.pop(9000), 6
    origin = floor = target = installed = attested = 0
    anchor = None
    for step, event in zip(STEPS, events):
        ms, action, h, rtt = step
        arrival = at.get(ms)
        if arrival:
            target = max(target, arrival)
            installed += int(arrival == installed+1)
        if ms in COLD:
            origin, anchor = ms, None
        ex = event["exchange"]
        if h:
            require(type(ex) is dict and ex.keys() == {"request", "replies", "result"}, "round")
            q, replies = ex["request"], ex["replies"]
            if ms == 3501:
                require(replies == events[1]["exchange"]["replies"], "old round changed")
            else:
                check_replies(rounds.keys, q, replies, observations(step, heads))
            verdict = rounds.round(q, replies, rtt, 0, floor)
            require((verdict is None) == (ms in REJECTED), "unexpected time verdict")
            anchor = None
            result = "REJECT"
            if verdict:
                spread = 2 if ms == 3505 else 0
                low, high = ms-spread, ms+spread+rtt
                require(verdict == (h, identity[h], low, high), "wrong interval or identity")
                if h < attested:
                    result = "HEAD_REGRESSION"
                else:
                    result, attested, anchor = "ACCEPT", h, (ms, low, high)
            require(ex["result"] == result, "admission of round")
            decisions[result] += 1
        else:
            require(ex is None, "extra exchange")
        interval, guard = None, "UNAVAILABLE"
        if anchor:
            received, lo, hi = anchor
            age = ms-received
            require(0 <= age <= 5000 and floor <= lo+age, "lease")
            floor, interval = lo+age, [lo+age, hi+age]
            if target == installed == attested and floor >= times[installed]:
                guard = "EXPIRED" if interval[1] >= times[installed]+4500 else "ACTIVE"
        # Separate assertions for critical controls, independent of the reported gate.
        unavailable = (ms in COLD | REJECTED | {9002} or (relay == 4 and 9000 <= ms < 13004))
        expect = "UNAVAILABLE" if unavailable else (
            "EXPIRED" if ms in (17490, 17500, 24500) else "ACTIVE")
        require(guard == expect, "control scenario")
        checks = 1 if not ms else 2+2*int(ms == 3000)
        if ms in REFRESH:
            require(guard == "ACTIVE", "refresh when closed")
            for src in (source, 3-source):
                item = renewals[len(refresh)]
                require((item["ms"], item["src"], item["before"]) == (ms, src, len(heights)),
                        "renewal timing")
                refresh.append(installed)
                checks += 1
        if ms:
            for src in (1, 2):
                outcome = guard
                if guard == "ACTIVE":
                    outcome = "POLICY_DENIED" if src == selectors[installed] else "SENT"
                item = probes[len(heights)]
                require((item["ms"], item["src"], item["outcome"]) == (ms, src, outcome),
                        "packet decision")
                heights.append(installed)
                checks += int(outcome == "SENT")
                counts[outcome] += 1
                if ms >= times[5] and src == source:
                    require(outcome != "SENT", "release after reported withdrawal")
                    after[outcome] += 1
        ledger = dict(target=target, installed=installed, identity=identity[installed].hex(),
                      timestamp=times[installed], selector=selectors[installed], floor=floor,
                      attested=attested, attested_id=identity[attested].hex())
        expected = dict(ms=ms, action=action, tick=ms-origin, arrival=arrival, exchange=ex,
                        check=dict(guard=guard, interval=interval, ledger=ledger), checks=checks)
        require(encode(event) == encode(expected), f"event or durable state at {ms}")
    checked = frames11.audit(log, heads, heights, renewal_heights=refresh)
    require(checked["sink_frames"] == counts["SENT"], "egress count")
    return dict(source=source, relay=relay, probes=len(probes), refreshes=len(refresh),
                outcomes=dict(counts), after_withdrawal=dict(after), rounds=dict(decisions),
                observations=sum(e["checks"] for e in events), restarts=len(COLD))


def verify(root, binary, *, keys, nonces):
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode) and binary.is_absolute(),
            "absolute paths")
    sums, paths, profiles, ids, held = {}, [], [], set(), set()
    prior = len(keys), len(nonces)

    def load(name):
        raw = regular(root/name, LIMIT)
        doc = json.loads(raw)
        require(type(doc) is dict and encode(doc) == raw, "record encoding")
        sums[name] = digest(raw)
        return doc

    for source in (1, 2):
        doc = load(f"chain-{source}.json")
        pins = decode(doc.pop("clock_keys"), 128)
        heads, frames, times, selectors = chain(doc, source, keys)
        profile = heads[1].profile
        profiles.append(profile.hex())
        require(tuple(times.values()) == ISSUES and tuple(selectors.values()) == (0,)*4+(source,)*4,
                "unexpected history")
        keys.update(pins[i:i+32] for i in range(0, 128, 32))
        for relay in (3, 4):
            path = load(f"{source}-{relay}.json")
            replay = Replay(binary, pins, profile, relay, nonces)
            paths.append(verify_path(path, source, relay, heads, frames, times, selectors, replay))
            log = path["path"]
            ids.update(row["id"] for row in log["probes"])
            ids.add(log["stream_id"])
            held.add(log["queued"])
    totals = {field: dict(sum((Counter(row[field]) for row in paths), Counter()))
              for field in ("outcomes", "after_withdrawal", "rounds")}
    issued = sum(totals["outcomes"].values())
    require(len(profiles) == len(set(profiles)) == 2 and len(keys)-prior[0] == 32
            and len(nonces)-prior[1] == sum(totals["rounds"].values()), "coverage or reuse")
    require(len(ids) == issued+4 and len(held) == 4, "repeated payload or ticket")
    require(set(os.listdir(root)) == sums.keys() and all(
        digest(regular(root/name, LIMIT)) == value for name, value in sums.items()), "inventory")
    return dict(paths=paths, profiles=profiles, sha256=sums, data_probes=issued, **totals,
                restarts=sum(row["restarts"] for row in paths), release_after_withdrawal=0,
                physical_links=False, measured_utc=False, independent_operators=False,
                public_replay_proves_process_loss=False, public_replay_decrypts=False)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify13.py ABS_EVIDENCE_DIRECTORY ABS_GO_BINARY")
    try:
        report = verify(Path(sys.argv[1]), Path(sys.argv[2]), keys=set(), nonces=set())
    except (OSError, KeyError, TypeError, IndexError, ValueError, RecursionError, InvalidSignature) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(report))
