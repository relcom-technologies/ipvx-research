"""Replay both public registry and packet records after private store removal."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-008")]
from packet_audit9 import audit
import verify8
from rehearse import digest, require, selected


def regular(path, limit):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit, "record type or size")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        require(os.path.samestat(before, os.fstat(fd)), "changed record")
        raw = stream.read(limit+1)
    require(len(raw) == before.st_size, "record length")
    return raw


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def expected_run(record, votes):
    # This compares the harness account to its declared protocol and votes.
    # No public signature attests a process kill, retry or storage loss.
    source, mask = record["source"], record["mask"]
    actions = []
    slots = selected(mask)
    for i, fault in enumerate(("journal", "mirror", "lost_both")):
        slot = slots[i]
        vote = votes[i*129:(i+1)*129]
        require(vote[0] == slot, "slot order")
        actions.append(dict(slot=slot, fault=fault, first_reply_bytes=65 if i == 2 else 0,
                            first_exit="normal" if i == 2 else "SIGKILL", conflict_first="REJECT",
                            journal_unavailable="REJECT", retry_identical=True,
                            recovered_vote_sha256=digest(vote[:1]+vote[65:])))
    return dict(source=source, mask=mask, first_restored=slots, approvals=actions,
                withheld=1 if source == 1 else 4,
                **{k: record[k] for k in ("profile", "initial", "final")})


def read_paths(data):
    reports = json.loads(data)
    require(type(reports) is dict and reports.keys() == {"controls", "changes"}
            and all(type(v) is dict and v.keys() == {"3", "4"} for v in reports.values())
            and encode(reports) == data, "path reports")
    return reports


def review(tool, legacy, root, actions):
    require(root.is_absolute() and actions.is_absolute(), "absolute paths")
    names = {"registry", "paths-1.json", "paths-2.json"}
    require(stat.S_ISDIR(root.lstat().st_mode) and set(os.listdir(root)) == names, "inventory")
    registry = root/"registry"
    report = verify8.review(tool, legacy, registry)
    runs, paths, sums = [], [], {}
    for record in report["records"]:
        source = record["source"]
        data = verify8.audit7.files(registry/f"{source}-{record['mask']}")
        first = f"{source}-first.bin"
        data[first] = regular(registry/first, 260)
        require({name: digest(raw) for name, raw in data.items()} == record["sha256"],
                "changed registry")
        runs.append(expected_run(record, data["votes.bin"]))
        name = f"paths-{source}.json"
        raw = regular(root/name, 256*1024)
        reports = read_paths(raw)
        sums[name] = digest(raw)
        for group in ("controls", "changes"):
            for relay in (3, 4):
                paths.append(audit(source, relay, data["local.bin"], data["enroll.bin"],
                                   data[first], data["boot.pcap"], reports[group][str(relay)],
                                   group == "changes"))
    require(len({p["queued_sha256"] for p in paths}) == 8, "queue reuse")
    expected = dict(runs=runs, private_homes_removed=True, independent_operators_established=False,
                    live_registry=False, physical_links=False)
    observed = regular(actions, 16384)
    require(encode(expected) == observed, "harness report")
    require(set(os.listdir(root)) == names and all(
        digest(regular(root/name, 256*1024)) == value for name, value in sums.items()), "changed paths")
    return dict(registry=report, paths=paths, paths_sha256=sums, actions_sha256=digest(observed),
                reported_process_events_independently_verified=False,
                physical_output_verified=False, finality_verified=False)


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("usage: verify9.py ABS_FOUNDING ABS_LEGACY ABS_EVIDENCE ABS_ACTIONS")
    try:
        result = review(*map(Path, sys.argv[1:]))
    except (OSError, ValueError, TypeError, RecursionError, InvalidSignature,
            subprocess.SubprocessError) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(result))
