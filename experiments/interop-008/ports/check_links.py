"""Reconcile four authenticated INTEROP-008 captures with Linux interface deltas."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_frames
from fixture import CASES, PACKET, PCAP, require


def interfaces():
    """Rebuild the ROUTE-003 graph, including both ends of all idle links."""
    names = set()
    for b in (3, 23):
        for j in range(6):
            q = j // 2
            path = (1, b, b+1+q, b+4+j, b+10+j, b+16+q, b+19, 2)
            for a, c in zip(path, path[1:]):
                names.update((f"r{a}p{c}", f"r{c}p{a}"))
    require(len(names) == 104, "interface inventory")
    return names


def bounded(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    require(len(raw) <= limit, f"oversized {path.name}")
    return raw


def document(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=check_frames.unique)


def fields(row, keys):
    require(type(row) is dict and row.keys() == set(keys.split()), "unexpected report fields")


def counters(actual, expected, name):
    require(type(actual) is list and len(actual) == 6 and all(type(n) is int for n in actual)
            and actual == expected, f"counter mismatch on {name}")


def compare_capture(raw, row):
    """Count from Ethernet source, destination and packet size after authenticated replay."""
    # Columns are TX packets, TX bytes, RX packets, RX bytes, TX drops and RX drops.
    expected = {name: [0]*6 for name in interfaces()}
    pos = len(PCAP)
    frames = octets = 0
    while pos < len(raw):
        require(pos + PACKET.size <= len(raw), "short packet header")
        _, _, size, original = PACKET.unpack_from(raw, pos)
        pos += PACKET.size
        require(14 <= size == original <= 1514 and pos + size <= len(raw), "packet length")
        src, dst = raw[pos+11], raw[pos+5]
        tx, rx = expected[f"r{src}p{dst}"], expected[f"r{dst}p{src}"]
        tx[0] += 1
        tx[1] += size
        rx[2] += 1
        rx[3] += size
        pos += size
        frames += 1
        octets += size

    observed = row["link_deltas"]
    require(type(observed) is dict and observed.keys() == expected.keys(), "interface set")
    for name, values in expected.items():
        counters(observed[name], values, name)
    counters(row["loopback_delta"], [0]*6, "lo")
    totals(row, frames, octets)
    return frames, octets


def totals(row, frames, octets):
    require(type(row["frames"]) is int and row["frames"] == frames
            and type(row["octets"]) is int and row["octets"] == octets, "traffic totals")
    require(type(row["elapsed_us"]) is int and 0 < row["elapsed_us"] <= 100_000_000,
            "elapsed time")


def reconcile(directory, schema):
    """Compare interface deltas with the captures already checked for this experiment."""
    results = document(bounded(directory/"results.json", 16_384))
    lines = bounded(directory/"attempts.jsonl", 4_096).split(b"\n")
    require(len(lines) == len(CASES)+1 and lines[-1] == b"", "attempt count or final LF")
    report = document(bounded(directory/"links.json", 65_536))
    fields(report, "schema peer_sha256 relay_sha256 no_ip all_carrier links_removed "
                   "elapsed_us frames octets trials")
    require(report["schema"] == schema, "link schema")
    for key in ("peer_sha256", "relay_sha256"):
        require(type(report[key]) is str and re.fullmatch("[0-9a-f]{64}", report[key]), key)
    # These are supervisor statements. Captures alone cannot prove isolation or cleanup.
    require(all(report[k] is True for k in ("no_ip", "all_carrier", "links_removed")),
            "supervisor flags")
    trials = report["trials"]
    require(type(trials) is list and len(trials) == len(CASES), "link trial count")
    frames = octets = elapsed = 0
    for (sender, fault), result, line, trial in zip(CASES, results, lines[:-1], trials, strict=True):
        require(document(line) == dict(sender=sender, fault=fault, label=result["label"]),
                "attempt order or label")
        fields(trial, "sender fault pcap_sha256 frames octets elapsed_us link_deltas loopback_delta")
        require((trial["sender"], trial["fault"]) == (sender, fault), "link trial order")
        raw = bounded(directory/f"{sender}-{fault}.pcap", 500_000)
        require(sha256(raw).hexdigest() == result["trace"]["pcap_sha256"] == trial["pcap_sha256"],
                "link capture digest")
        count, size = compare_capture(raw, trial)
        if schema == "INTEROP-008/clock/1":
            require(result["timing"]["finished"] <= trial["elapsed_us"], "observer exceeds trial")
        frames += count
        octets += size
        elapsed += trial["elapsed_us"]
    totals(report, frames, octets)
    require(elapsed <= report["elapsed_us"], "trials exceed total elapsed time")
    return frames, octets


def check(directory):
    verified = check_frames.check(directory)
    frames, octets = reconcile(directory, "INTEROP-008/veth/1")
    require(verified == frames == 1_204 and octets == 1_457_778, "planned traffic")
    return frames, octets


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_links.py EVIDENCE_FOLDER")
    try:
        count, size = check(Path(sys.argv[1]))
    except (OSError, InvalidTag, KeyError, TypeError, ValueError, RecursionError) as error:
        sys.exit(f"invalid link evidence: {error}")
    print(f"{count} edge frames, {size} Ethernet bytes checked across 4 trials, 104 interfaces and lo")
