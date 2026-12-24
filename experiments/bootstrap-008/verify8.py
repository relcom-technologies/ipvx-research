"""Replay the two public BOOTSTRAP-008 sets without any private stores.

The public bytes establish the signed contents and selected signer sets.
They cannot establish signing order, private custody or witness availability.
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-007")]
from bodies8 import messages, verify_initial
import audit7
from rehearse import digest, flip, invoke, require, selected


CASES = {1: 14, 2: 7}
INVENTORY = {f"{s}-{mask}" for s, mask in CASES.items()} | {f"{s}-first.bin" for s in CASES}


def _initial_file(directory, name):
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_size == 4*65, "initial vote file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before, opened), "file changed")
        raw = stream.read(4*65+1)
    require(len(raw) == 4*65 and raw[::65] == bytes(range(1, 5)), "initial slot order")
    return raw


def _check_votes(data, first, source, mask, ids):
    pins, enrollment, votes = data["local.bin"], data["enroll.bin"], data["votes.bin"]
    initial, absent = messages(pins, enrollment, None)
    start, final = messages(pins, enrollment, source)
    require(absent is None and start == initial and final is not None, "initial state changed")
    require(digest(initial) == ids["initial"] and digest(final) == ids["final"], "checkpoint IDs")
    # Verify even the signer not represented in the final capture.
    verify_initial(pins, initial, first)
    require(votes[::129] == bytes(selected(mask)), "paired slot order")
    for pos in range(0, len(votes), 129):
        begin = 65*(votes[pos]-1)
        require(first[begin:begin+65] == votes[pos:pos+65], "initial signature differs")


def _readers(tool, legacy, path, other, data, foreign, source, ids):
    local, capture = data["local.bin"], data["boot.pcap"]
    raw, votes = local+data["enroll.bin"], data["votes.bin"]
    reverse = b"".join(votes[i:i+129] for i in reversed(range(0, len(votes), 129)))
    require(invoke(tool, ("assemble", source), raw+reverse) == capture, "reverse reassembly")
    check = ("check", source, digest(local))
    require(json.loads(invoke(tool, check, local+capture)) == ids, "inspection")
    invoke(tool, ("check", source, digest(foreign)), foreign+capture, reject=True)
    invoke(tool, check, local+flip(capture), reject=True)
    invoke(tool, ("assemble", source), raw+flip(votes), reject=True)

    commands = ([legacy], [sys.executable, "-I", "-B", HERE.parent/"bootstrap-003"/"provision.py"])
    args = [path/"boot.pcap", str(source), str(audit7.EPOCH+4), "--trusted-test-clock"]
    for command in commands:
        for match, directory in ((True, path), (False, other)):
            result = subprocess.run([*command, directory/"local.bin", *args], input=b"",
                                    capture_output=True, timeout=15)
            if match:
                require(result.returncode == 0 and not result.stderr and json.loads(result.stdout) == ids,
                        "legacy reader disagreement")
            else:
                require((result.returncode, result.stdout, result.stderr) == (1, b"", b"REJECT\n"),
                        "legacy foreign pins")
    return len(commands)


def review(tool, legacy, root):
    require(all(p.is_absolute() for p in (tool, legacy, root)), "absolute paths")
    paths = {s: root/f"{s}-{m}" for s, m in CASES.items()}
    records, keys = [], set()
    readers = 0
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(set(os.listdir(directory)) == INVENTORY, "series inventory")
        sets = {s: audit7.files(path) for s, path in paths.items()}
        for source, mask in CASES.items():
            path, data = paths[source], sets[source]
            name = f"{source}-first.bin"
            first = _initial_file(directory, name)
            report = audit7.audit(path)
            require((report["source"], report["mask"]) == (source, mask), "source or mask")
            ids = {k: report[k] for k in ("profile", "initial", "final")}
            require(len(set(ids.values())) == 3, "checkpoint collision")
            _check_votes(data, first, source, mask, ids)
            roster = data["roster.bin"]
            keys.update(roster[i:i+32] for i in range(0, len(roster), 32))
            readers += _readers(tool, legacy, path, paths[3-source], data,
                                sets[3-source]["local.bin"], source, ids)
            sums = {k: digest(v) for k, v in data.items()}
            sums[name] = digest(first)
            records.append(dict(report, sha256=sums, initial_slots=list(first[::65]),
                                paired_slots=list(data["votes.bin"][::129])))
        require(len(keys) == 24 and records[0]["profile"] != records[1]["profile"], "reused deployment")
        require(set(os.listdir(directory)) == INVENTORY, "changed series inventory")
        for source, path in paths.items():
            name = f"{source}-first.bin"
            require(audit7.files(path) == sets[source]
                    and digest(_initial_file(directory, name)) == records[source-1]["sha256"][name],
                    "changed evidence")
    finally:
        os.close(directory)
    return dict(records=records, keys=len(keys), frames=sum(r["frames"] for r in records),
                octets=sum(r["octets"] for r in records),
                initial_votes=sum(len(r["initial_slots"]) for r in records),
                paired_votes=sum(len(r["paired_slots"]) for r in records),
                legacy_matches=readers, legacy_foreign_refusals=readers,
                independent_operators_established=False)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: verify8.py ABS_FOUNDING ABS_LEGACY ABS_ROOT")
    try:
        result = review(*map(Path, sys.argv[1:]))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit("REJECT: " + str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
