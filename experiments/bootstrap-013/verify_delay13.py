"""Reconstruct the delayed-notice comparison from public registry, time and DATA records."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify13 import (ISSUES, LIMIT, Replay, chain, check_replies, decode, digest, encode,
                      frames11, regular, require)
from bcp.wire import decode_ethernet


TICKS = (0, 3000, 5000, 6000, 8100, 9000, 9001, 9002, 9749, 9750, 10499, 10500, 10501)
ARRIVALS = {0: 1, 3000: 2, 5000: 3, 6000: 4, 10501: 5}
NOTICE = {"prompt": 9000, "split": 9750, "delayed": 9750, "last": 10501}


def _round(exchange, replay, identity, ms, mode, installed, floor):
    """Authenticate all four observations, including the one causing a split refusal."""
    require(type(exchange) is dict and exchange.keys() == {"request", "replies", "result"}, "round")
    mixed = mode == "split" and 9000 <= ms < NOTICE[mode]
    h = 5 if ms >= NOTICE[mode] or mixed else installed
    expected = []
    for slot in range(1, 5):
        height = 4 if mixed and slot == 4 else h
        expected.append((slot, height, identity[height], ms, ms))
    q, replies = exchange["request"], exchange["replies"]
    check_replies(replay.keys, q, replies, expected)
    verdict = replay.round(q, replies, 0, 0, floor)
    require(verdict == (None if mixed else (h, identity[h], ms, ms)), "time estimate")
    require(exchange["result"] == ("REJECT" if mixed else "ACCEPT"), "time result")
    return ("mixed", None) if mixed else ("exact", h)


def verify_path(doc, source, mode, heads, initial, times, selectors, replay):
    require(doc.keys() == {"events", "path"}, "report shape")
    events, log = doc["events"], doc["path"]
    require(type(events) is list and len(events) == len(TICKS), "event count")
    require(type(log) is dict and log["source"] == source and log["relay"] == 4
            and log["initial_update"] == initial.hex(), "registration")
    probes, renewals = log["probes"], log["renewals"]
    require(type(probes) is list and len(probes) == 2*(len(TICKS)-1)
            and type(renewals) is list and len(renewals) == 4, "packet ledgers")
    identity = {h: snapshot.checkpoint.block_hash for h, snapshot in heads.items()}
    outcomes, after, rounds = Counter(), Counter(), Counter()
    heights, refresh, late = [], [], []
    floor = installed = attested = origin = 0
    for ms, event in zip(TICKS, events):
        require(type(event) is dict, "event")
        arrival = ARRIVALS.get(ms)
        if arrival:
            installed = arrival
        exchange = event["exchange"]
        interval = None
        if ms == 9001:
            require(exchange is None, "exchange on cold boot")
            action, origin = "restart", ms
        else:
            action, h = _round(exchange, replay, identity, ms, mode, installed, floor)
            rounds[exchange["result"]] += 1
            if h is not None:
                require(h >= attested, "head regression")
                attested, floor, interval = h, ms, [ms, ms]

        # A fresh time report can withhold an old grant but cannot install a new one.
        guard = "UNAVAILABLE"
        if interval and installed == attested and floor >= times[installed]:
            guard = "EXPIRED" if ms >= times[installed]+4500 else "ACTIVE"
        checks = 1 if not ms else 2+2*int(ms == 3000)
        if ms in (3000, 8100):
            require(guard == "ACTIVE", "closed renewal")
            for src in (source, 3-source):
                row = renewals[len(refresh)]
                require((row["ms"], row["src"], row["before"]) == (ms, src, len(heights)),
                        "renewal timing")
                refresh.append(installed)
                checks += 1
        if ms:
            for src in (1, 2):
                outcome = guard
                if guard == "ACTIVE":
                    outcome = "POLICY_DENIED" if src == selectors[installed] else "SENT"
                row = probes[len(heights)]
                require((row["ms"], row["src"], row["outcome"]) == (ms, src, outcome),
                        "probe decision")
                heights.append(installed)
                outcomes[outcome] += 1
                checks += int(outcome == "SENT")
                if src == source and ms >= times[5]:
                    after[outcome] += 1
                    if outcome == "SENT":
                        late.append(ms-times[5])
        ledger = dict(target=installed, installed=installed, identity=identity[installed].hex(),
                      timestamp=times[installed], selector=selectors[installed], floor=floor,
                      attested=attested, attested_id=identity[attested].hex())
        expected = dict(ms=ms, action=action, tick=ms-origin, arrival=arrival, exchange=exchange,
                        check=dict(guard=guard, interval=interval, ledger=ledger), checks=checks)
        require(encode(event) == encode(expected), f"event or durable state at {ms}")

    evidence = frames11.audit(log, heads, heights, renewal_heights=refresh)
    require(evidence["sink_frames"] == outcomes["SENT"], "egress count")
    return dict(source=source, mode=mode, relay=4, probes=len(probes), refreshes=len(refresh),
                outcomes=dict(outcomes), after_withdrawal=dict(after), rounds=dict(rounds),
                observations=sum(event["checks"] for event in events), restarts=1,
                late_offsets_ms=late, sink_frames=evidence["sink_frames"])


def verify(root: Path, binary: Path, *, keys: set, nonces: set) -> dict:
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode) and binary.is_absolute(),
            "absolute paths")
    prior = len(keys), len(nonces)
    sums, profiles, paths = {}, [], []
    ids, sessions, held = set(), set(), set()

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
        require(tuple(times.values()) == ISSUES and tuple(selectors.values()) == (0,)*4+(source,)*4,
                "unexpected history")
        profile = heads[1].profile
        profiles.append(profile.hex())
        keys.update(pins[i:i+32] for i in range(0, 128, 32))
        for mode in NOTICE:
            path = load(f"{source}-{mode}.json")
            replay = Replay(binary, pins, profile, 4, nonces)
            paths.append(verify_path(path, source, mode, heads, frames[1, 4], times, selectors, replay))
            log = path["path"]
            ids.add(log["stream_id"])
            ids.update(row["id"] for row in log["probes"])
            held.add(log["queued"])
            for confirm in (log["setup"][2], log["setup"][5]):
                sessions.add(decode_ethernet(bytes.fromhex(confirm), profile)[2].fields["session"])

    totals = {field: dict(sum((Counter(row[field]) for row in paths), Counter()))
              for field in ("outcomes", "after_withdrawal", "rounds")}
    issued = sum(totals["outcomes"].values())
    require(len(set(profiles)) == 2 and len(keys)-prior[0] == 32
            and len(nonces)-prior[1] == sum(totals["rounds"].values()), "coverage or reuse")
    require(len(ids) == issued+len(paths) and len(held) == len(paths)
            and len(sessions) == 2*len(paths), "repeated payload, ticket or session")
    require(set(os.listdir(root)) == sums.keys() and all(
        digest(regular(root/name, LIMIT)) == value for name, value in sums.items()), "inventory")
    return dict(paths=paths, profiles=profiles, sha256=sums, data_probes=issued, **totals,
                restarts=len(paths), release_after_withdrawal=totals["after_withdrawal"].get("SENT", 0),
                physical_links=False, measured_utc=False, independent_operators=False,
                public_replay_proves_process_loss=False, public_replay_decrypts=False)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify_delay13.py ABS_EVIDENCE_DIRECTORY ABS_GO_BINARY")
    try:
        report = verify(Path(sys.argv[1]), Path(sys.argv[2]), keys=set(), nonces=set())
    except (OSError, KeyError, TypeError, IndexError, ValueError, RecursionError, InvalidSignature) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(report))
