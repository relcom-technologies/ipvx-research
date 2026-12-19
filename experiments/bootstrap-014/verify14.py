"""Replay public BOOTSTRAP-014 bytes, interleaving and reported timing."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-011")]
from chain14 import chain
from notice14 import parse_notice, require
from timing14 import metrics
from independent14 import check_cache
from verify11 import digest, encode, frames11, regular
from bcp.wire import decode_ethernet

LIMIT = 512*1024
MODES = ("full", "wait", "push", "retry")
COMPACT = ("full", "cached", "notice", "empty")


def verify_go(binary, local, relay, frame, head):
    request = local+bytes([relay])+frame
    p = subprocess.run([binary], input=request, capture_output=True, timeout=10, env={})
    expected = bytes([head.height])+head.identity
    require((p.returncode, p.stdout, p.stderr) == (0, expected, b""), "Go notice")


def verify_path(doc, source, mode, local, heads, frames, binary):
    relay = source+2
    require(type(doc) is dict and doc.keys() == {"request_ns", "certified_ns", "dispatch",
            "controls", "samples", "path"}, "report shape")
    path = doc["path"]
    require(type(path) is dict and path["source"] == source and path["relay"] == relay
            and path["initial_update"] == frames[1, relay].hex(), "initial registration")
    values = metrics(doc, source, mode)
    full = frames[3, relay]
    # Extract the certificate from the independently reconstructed signed H3.
    expected = full[:14]+b"IXN4"+full[22:383]
    controls = doc["controls"]
    for i, (tx, rx) in enumerate(zip(doc["dispatch"], controls, strict=True)):
        require(tx.keys() == {"start_ns", "end_ns", "frame"}, "dispatch fields")
        installation = i == len(controls)-1
        compact_frame = mode in ("cached", "empty") and i == 0
        extra = {}
        if compact_frame:
            raw = bytes.fromhex(tx["frame"])
            check_cache(frames, relay, raw, rx["restored"], mode == "cached")
            extra["restored"] = rx["restored"]
        else:
            raw = full if installation else expected
        require(tx["frame"] == rx["frame"] == raw.hex(), "control bytes")
        if not installation or compact_frame:
            notice = raw[:14]+b"IXN4"+raw[51:] if compact_frame else raw
            head = parse_notice(local, relay, notice)
            require(head.height == 3 and head.identity == heads[3].checkpoint.block_hash,
                    "notice identity")
            verify_go(binary, local, relay, notice, head)
        h = 3 if installation else 2
        event = dict(frame=raw.hex(), received_ns=rx["received_ns"], verified_ns=rx["verified_ns"],
                     done_ns=rx["done_ns"], reopened=not installation and i == 0,
                     target=3, contiguous=h, installed=h,
                     guard="ACTIVE" if installation else "UNAVAILABLE", **extra)
        require(encode(rx) == encode(event), "reader state")
    renewals, probes = path["renewals"], path["probes"]
    require(type(renewals) is list and len(renewals) == 2, "route count")
    for item, src in zip(renewals, (source, 3-source)):
        require((item["ms"], item["src"], item["before"]) == (3000, src, 0), "route refresh")
    heights = []
    counts = Counter()
    for sample, probe in zip(doc["samples"], probes, strict=True):
        require(sample.keys() == {"start_ns", "sink_ns", "done_ns"}, "sample fields")
        # A complete install is the only transition to H3 on the packet path.
        installed = sample["start_ns"] >= controls[-1]["done_ns"]
        heights.append(3 if installed else 2)
        counts[probe["outcome"]] += 1
    data = frames11.audit(path, heads, heights, renewal_heights=[2, 2])
    require(counts["SENT"] == data["sink_frames"] and
            counts["UNAVAILABLE"] == data["blocked_before_admission"], "sink replay")
    return dict(source=source, relay=relay, mode=mode, outcomes=dict(counts),
                control_octets=sum(len(row["frame"])//2 for row in controls),
                observations=len(probes), **values)


def dispatch_order(paths, source, compact):
    """The issuer sends over four separate links from one serialized thread."""
    require(len({(p["request_ns"], p["certified_ns"]) for p in paths.values()}) == 1,
            "different issuances")
    sequence = (COMPACT, ("notice", "empty")) if compact else (
        ("full", "push"), ("push", "retry"), ("wait", "push", "retry"))
    indexes = Counter()
    end = 0
    for group in sequence:
        for mode in group if source == 1 else reversed(group):
            row = paths[mode]["dispatch"][indexes[mode]]
            require(row["start_ns"] >= end, "dispatch rotation")
            end = row["end_ns"]
            indexes[mode] += 1


def verify(root, binary, *, keys, sessions, ids, compact=False):
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode)
            and binary.is_absolute() and stat.S_ISREG(binary.lstat().st_mode), "paths")
    sums, profiles, paths = {}, [], []
    before = len(keys), len(sessions), len(ids)

    def load(name):
        raw = regular(root/name, LIMIT)
        doc = json.loads(raw)
        require(type(doc) is dict and encode(doc) == raw, "record encoding")
        sums[name] = digest(raw)
        return doc

    for source in (1, 2):
        history = load(f"chain-{source}.json")
        heads, frames, _, _ = chain(history, source, keys)
        profile = heads[1].profile
        profiles.append(profile.hex())
        local = bytes.fromhex(history["local"])
        traces = {}
        for mode in COMPACT if compact else MODES:
            doc = traces[mode] = load(f"{source}-{mode}.json")
            paths.append(verify_path(doc, source, mode, local, heads, frames, binary))
            log = doc["path"]
            ids.add(log["stream_id"])
            ids.update(row["id"] for row in log["probes"])
            for i in (2, 5):
                frame = bytes.fromhex(log["setup"][i])
                sessions.add(decode_ethernet(frame, profile)[2].fields["session"])
        dispatch_order(traces, source, compact)
    require(len(set(profiles)) == 2 and
            (len(keys)-before[0], len(sessions)-before[1], len(ids)-before[2]) == (24, 16, 8*77),
            "coverage or reuse")
    require(set(os.listdir(root)) == sums.keys() and all(
        digest(regular(root/name, LIMIT)) == value for name, value in sums.items()), "inventory")
    totals = sum((Counter(row["outcomes"]) for row in paths), Counter())
    return dict(paths=paths, profiles=profiles, sha256=sums, data_probes=sum(totals.values()),
                outcomes=dict(totals), late_sends=sum(len(row["late_offsets_ns"]) for row in paths),
                reverse_blocked=sum(row["reverse_blocked"] for row in paths),
                withdrawn_sends_after_verification=0, physical_links=False,
                independent_operators=False, public_replay_attests_time=False,
                public_replay_decrypts=False)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[3:] not in ([], ["--compact"]):
        sys.exit("usage: verify14.py ABS_EVIDENCE_DIRECTORY ABS_GO_BINARY [--compact]")
    try:
        report = verify(Path(sys.argv[1]), Path(sys.argv[2]), keys=set(), sessions=set(), ids=set(),
                        compact=len(sys.argv) == 4)
    except (OSError, KeyError, TypeError, IndexError, AttributeError, ValueError, RecursionError,
            subprocess.SubprocessError, InvalidSignature) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(report))
