"""Reconstruct STREAM-014 from public files, two PCAPs and the trial ledger."""
from hashlib import sha256
import hmac
import json
from pathlib import Path
import struct
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_bulk as bulk
import audit_time
import sites
from bcp.wire import decode_ethernet
from capture_reader import HEADER, bounded, document
from topology import PROFILE, check, handshakes, mac


CASES = tuple((source, fault) for source in (2, 1) for fault in ("prefix7", "final"))
CONTENTS = {"control.json", "control.pcap", "trial.json", "bulk.pcap"}
TRIAL = {"source", "fault", "sha256", "timing", "receiver", "exit_us", "lost"}
PLANNED = {"prefix7": (322, 412_020, 8_960), "final": (287, 362_390, 2_560)}


def directory(path, entries):
    check(path.is_dir() and not path.is_symlink() and {f.name for f in path.iterdir()} == entries,
          "unexpected evidence directory contents")


def public_file(root, source):
    cases = bounded(HERE.parent/"stream-013"/"cases.json", 64*1024)
    check(sha256(cases).hexdigest() == "1d24f08e6b36c61901a1f857e7c96c0361684f6d4be6c3879e97b6507e6213d1",
          "public input revision")
    expected = cases[:bulk.TOTAL] if source == 1 else cases[-bulk.TOTAL:]
    payload = bounded(root/f"input-{source}", bulk.TOTAL)
    check(len(payload) == bulk.TOTAL and payload == expected, "public input bytes")
    return payload


def control_clock(control, timing):
    # Setup advances one microsecond per hop, with synthetic HELLO spacing.
    # After the second receipt these clocks share the elapsed observer.
    ticks = []
    for i, pairs in enumerate(handshakes()):
        first = len(ticks)+1+i*1_020_000
        ticks.extend(range(first, first+3*len(pairs)))
    # The 136 advertisements and two 14-hop exchanges have no round gaps.
    ticks.extend(range(ticks[-1]+1, ticks[-1]+1+136+28))
    check(control["observed_us"][:320] == ticks, "synthetic setup clock")
    for start, entry in zip((292, 306), control["opens"], strict=True):
        check((entry["picked_us"], entry["return_us"]) == (ticks[start-1], ticks[start+6]),
              "opening clock")
    if not control["renewals"]:
        check(timing["renewed"] is None, "grant without refresh")
        return None
    renewal, = control["renewals"]
    begin = renewal["start_us"]-ticks[-1]
    end = renewal["end_us"]-ticks[-1]
    check(renewal["index"] == 1 and 2_500_000 <= begin <= 2_650_000
          and timing["stopped"] < begin < end <= timing["renewed"]
          and end < min(begin+500_000, bulk.GRANT), "signed refresh interval")
    granted, = (e["seen"] for e in timing["events"] if e["op"] == "granted")
    check(timing["renewed"] <= granted < min(begin+500_000, bulk.GRANT), "worker renewal")
    return end-begin


def packets(raw):
    """Walk records only after the corresponding replay has verified their bounds."""
    offset = len(HEADER)
    while offset < len(raw):
        size = bulk.PACKET.unpack_from(raw, offset)[2]
        offset += bulk.PACKET.size
        yield raw[offset:offset+size]
        offset += size


def freshness(case, paths, ends, seen):
    """Check all 52 session confirmations and the four opened content keys."""
    control = bounded(case/"control.pcap", len(HEADER)+334*(16+1514))
    records = packets(control)
    fresh = []
    for i in range(156):
        frame = next(records)
        if i % 3 == 2:
            fresh.append(decode_ethernet(frame, PROFILE)[2].fields["session"])
    for path, end in zip(paths, ends, strict=True):
        fresh.extend((path["context"], end["data"], end["ack"]))
    check(len(set(fresh)) == 58 and seen.isdisjoint(fresh), "reused session, context or key")
    seen.update(fresh)


def submissions(row, raw, path, end, payload):
    """Authenticate the dropped hop-zero submission without counting an ingress."""
    nodes = path["nodes"]
    if row["fault"] == "prefix7":
        kind, count, first, pos, seq = bulk.DATA, 8, 20_480, 29_440, 24
        link, key, plain = path["forward"][0], end["data"], payload[pos:pos+bulk.CHUNK]
    else:
        kind, count, first, pos, seq = bulk.ACK, 2, 40_960, bulk.TOTAL, 5
        nodes = nodes[::-1]
        link, key, plain = path["reverse"][-1], end["ack"], sha256(payload).digest()
    check(audit_time.hex_bytes(row["lost"], 138+len(plain)), "lost frame encoding")
    frame = bytes.fromhex(row["lost"])
    header = bulk.HEADER.pack(b"IXB2", kind, 0, count, path["context"], first, pos, seq)
    check(frame[:78] == mac(nodes[1])+mac(nodes[0])+b"\x88\xb6"+header, "lost frame header")
    check(hmac.compare_digest(frame[-32:], hmac.digest(link, frame[:-32], "sha256")),
          "lost link authenticator")
    nonce = frame[78:90]
    try:
        body = AESGCM(key).decrypt(nonce, frame[90:-32], header[:5]+header[6:56])
    except InvalidTag as exc:
        raise ValueError("lost content authenticator") from exc
    check(body == plain, "lost frame contents")

    issued = []
    for packet in packets(raw):
        if packet[19] != 0:
            continue
        if packet[18] == kind and packet[22:54] == path["context"]:
            check(packet[78:90] != nonce, "repeated lost nonce")
        if packet[18] == bulk.ACK:
            issued.append(packet.hex())
    if kind == bulk.ACK:
        issued.insert(4, row["lost"])
    actual = [r["ack"] for _, _, r in row["receiver"] if r.get("ack")]
    check(actual == issued, "receiver ACK bytes")


def read(directory_root, source, fault, *, seen=None):
    """Replay one complete case from a series directory, including its inputs."""
    root = Path(directory_root)
    check(type(source) is int and (source, fault) in CASES and not root.is_symlink(), "case")
    case = root/f"{source}-{fault}"
    directory(case, CONTENTS)
    payload = public_file(root, source)
    try:
        row = document(bounded(case/"trial.json", 128*1024))
        check(row.keys() == TRIAL and type(row["source"]) is int and row["source"] == source
              and row["fault"] == fault and row["sha256"] == sha256(payload).hexdigest(),
              "trial fields or input digest")
        control, (paths, ends) = sites.recover(case, source, fault, payload)
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc
    raw = bounded(case/"bulk.pcap", 499_999)
    summary = bulk.audit(raw, paths, ends, payload, fault)
    check((summary["edges"], summary["octets"], summary["compared_bytes"]) == PLANNED[fault]
          and summary["accepted_acks"] == 5, "planned traffic")
    intervals = audit_time.verify(row, summary.pop("groups"))
    refresh = control_clock(control, row["timing"])
    submissions(row, raw, paths[0], ends[0], payload)
    if seen is not None:
        freshness(case, paths, ends, seen)
    return dict(source=source, fault=fault, sha256=row["sha256"], paths=[p["nodes"] for p in paths],
                control_frames=len(control["frames"]), refresh_us=refresh, **summary, **intervals)


def verify(directory_root):
    root = Path(directory_root)
    directory(root, {"input-1", "input-2"} | {f"{s}-{f}" for s, f in CASES})
    seen = set()
    rows = [read(root, source, fault, seen=seen) for source, fault in CASES]
    check(len({r["sha256"] for r in rows}) == 2, "indistinguishable inputs")
    return rows


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: verify14.py ABSOLUTE_SERIES_DIRECTORY")
    try:
        print(json.dumps(verify(sys.argv[1]), sort_keys=True))
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"invalid STREAM-014 evidence: {error}")
