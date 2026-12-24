"""Recheck the public paths, including the port state at the scheduled release."""
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit10 import audit
from cache10 import parse, Pins, Port, accept
from fresh10 import EPOCH, Guard
from verify9 import verify8, digest, require, encode, regular


# Independent transcription of plan.md. No imports from the trial driver.
PLAN = {"connected": ("second", 4499, "STALE"),
        "unseen": (None, 4499, "SENT"),
        "duplicate": ("first", 4499, "SENT"),
        "boundary": ("first", 4500, "EXPIRED"),
        "late": (None, 4501, "EXPIRED"),
        "incomplete": ("partial", 4499, "UNAVAILABLE")}


def check_time(case, local, log):
    change, ms, expected = PLAN[case]
    updates = log["updates"]
    first = log["initial_update"]
    second = updates[-2]["frame"]
    before = {"first": [dict(ms=4100, frame=first, outcome="INSTALLED")],
              "second": [dict(ms=4000, frame=second, outcome="INSTALLED")],
              "partial": [dict(ms=4000, frame=second[:-2], outcome="support length")],
              None: []}
    require(updates[:-2] == before[change] and log["release_ms"] == ms, "schedule")
    p = parse(local)
    pins = Pins(p.profile, 0, p.start, p.witnesses)
    guard = Guard()
    with tempfile.TemporaryDirectory() as work, closing(
            Port(Path(work)/"tip", pins, provision=True)) as port:
        installed = None

        def apply(event):
            nonlocal installed
            now = EPOCH + event["ms"]//1000
            try:
                accept(port, log["relay"], bytes.fromhex(event["frame"]), now=now,
                       trusted=True, namespace=p.namespace)
            except ValueError as exc:
                require(str(exc) == event["outcome"], "update refusal")
            else:
                require(event["outcome"] == "INSTALLED", "unexpected acceptance")
                installed = port.current(now=now, trusted=True).identity

        def observe(tick):
            return guard.observe(port, EPOCH + tick//1000, tick, trusted=True, installed=installed)

        apply(dict(ms=0, frame=first, outcome="INSTALLED"))
        _, bound = observe(0)
        require(bound == bytes.fromhex(log["initial"]), "initial binding")
        for event in updates[:-2]:
            apply(event)
        row, key = observe(ms)
        head = port.current(now=EPOCH+4, trusted=True)
        require(head.height == (2 if change in ("second", "partial") else 1), "head at release")
        outcome = row["code"] if key is None else ("SENT" if key == bound else "STALE")
        require(outcome == expected == log["release"], "release result")
        for event in updates[-2:]:
            apply(event)
        require(observe(4750)[1] == bytes.fromhex(log["final"]), "repaired binding")
        return dict(case=case, release_ms=ms, height=head.height, release=outcome)


def review(tool, legacy, root):
    require(root.is_absolute(), "absolute evidence directory")
    names = {"registry", "paths-1.json", "paths-2.json"}
    require(stat.S_ISDIR(root.lstat().st_mode) and set(os.listdir(root)) == names, "inventory")
    registry = root/"registry"
    report = verify8.review(tool, legacy, registry)
    paths, sums, identities = [], {}, set()
    for record in report["records"]:
        source = record["source"]
        data = verify8.audit7.files(registry/f"{source}-{record['mask']}")
        first = f"{source}-first.bin"
        data[first] = regular(registry/first, 260)
        require({name: digest(raw) for name, raw in data.items()} == record["sha256"],
                "changed registry")
        name = f"paths-{source}.json"
        raw = regular(root/name, 512*1024)
        logs = json.loads(raw)
        require(encode(logs) == raw and type(logs) is dict and set(logs) == {"3", "4"},
                "path inventory")
        sums[name] = digest(raw)
        for relay in (3, 4):
            cases = logs[str(relay)]
            require(type(cases) is dict and cases.keys() == PLAN.keys(), "cases")
            for case, log in cases.items():
                frames = audit(data["local.bin"], data["boot.pcap"], data[first], log)
                require((log["source"], log["relay"]) == (source, relay), "path assignment")
                timing = check_time(case, data["local.bin"], log)
                identities.update(log[k] for k in ("stream_id", "fresh_id", "reverse_id"))
                paths.append(dict(source=source, relay=relay, **timing, **frames))
    require(len({p["queued_sha256"] for p in paths}) == 24 and len(identities) == 72, "path reuse")
    require(set(os.listdir(root)) == names and all(
        digest(regular(root/name, 512*1024)) == value for name, value in sums.items()), "changed paths")
    return dict(registry=report, paths=paths, paths_sha256=sums,
                releases=dict(Counter(p["release"] for p in paths)),
                process_order_verified=False, elapsed_time_verified=False,
                physical_output_verified=False, finality_verified=False)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: verify10.py ABS_FOUNDING ABS_LEGACY ABS_EVIDENCE")
    try:
        result = review(*map(Path, sys.argv[1:]))
    except (OSError, ValueError, TypeError, RecursionError, InvalidSignature,
            subprocess.SubprocessError) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(result))
