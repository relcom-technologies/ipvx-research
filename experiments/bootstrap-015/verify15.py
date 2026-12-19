"""Replay the complete trial from public inputs. Does not import the driver."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-014"), str(HERE.parent/"bootstrap-011")]
from timing15 import LIMIT, metrics
from chain14 import chain, require
from independent14 import check_cache
from verify11 import digest, encode, frames11, regular
from bcp.wire import decode_ethernet

MODES = ("full", "cached", "pull", "request-loss", "reply-loss", "silent")
RESULTS = dict(full=(), cached=(), pull=("DELIVER",), silent=("OFFLINE",)*3)
RESULTS.update({"request-loss": ("REQUEST_LOST", "DELIVER"),
                "reply-loss": ("REPLY_LOST", "DELIVER")})


def read_request(raw):
    """Check the complete manual interface independently of the sender and Go."""
    require(type(raw) is bytes and len(raw) == 180, "request size")
    relay, key, target = raw[0], raw[1:33], raw[33:65]
    require(relay in (3, 4) and any(key) and any(target), "local bindings")
    link = bytes((2, 1, 0, 0, 0, 5, 2, 1, 0, 0, 0, relay, 0x88, 0xb5))
    require(raw[65:83] == link+b"IXQ5" and raw[83] in (1, 2, 3) and raw[84:116] == target,
            "request binding")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            raw[116:], b"IPvX/BOOTSTRAP-015/request\0"+raw[65:116])
    except InvalidSignature:
        raise ValueError("request signature") from None
    return raw[83:84]


def audit_service(doc, mode, relay, target, full):
    # Derive the enrolled key from the verified state. No query supplies a key.
    start = 383+64*(relay-1)
    prefix = bytes([relay])+full[start:start+32]+target
    delivery = doc["dispatch"]
    service = doc["service"]
    require(type(service) is list and len(service) == len(doc["queries"]), "provider count")
    outgoing = consumed = offline = 0
    events = []
    for n, (query, event, result) in enumerate(
            zip(doc["queries"], service, RESULTS[mode], strict=True), 1):
        frame = bytes.fromhex(query["frame"])
        require(query["frame"] == frame.hex() and read_request(prefix+frame) == bytes([n]),
                "query number or encoding")
        receive, decision = event["observed_ns"], event["decided_ns"]
        require(type(receive) is type(decision) is int
                and query["sent_ns"] <= receive <= decision <= LIMIT, "provider clock")
        answered = result in ("DELIVER", "REPLY_LOST")
        expected = dict(observed_ns=receive, decided_ns=decision, frame=frame.hex(),
                        response=full.hex() if answered else None, result=result)
        require(encode(event) == encode(expected), "provider result")
        outgoing += len(frame)+len(full)*answered
        # Observing an attempt in the loss controller does not constitute
        # delivery to a running provider. Count each receiver separately.
        consumed += len(frame)*answered
        offline += len(frame)*(result == "OFFLINE")
        end = decision
        if result == "DELIVER":
            require(decision <= delivery[1]["start_ns"], "unsolicited dispatch")
            end = delivery[1]["end_ns"]
        events.append((receive, end))
    return outgoing, consumed, offline, events


def verify_path(doc, source, mode, heads, frames):
    relay = source+2
    require(type(doc) is dict and doc.keys() == {"request_ns", "certified_ns", "dispatch",
            "controls", "queries", "service", "samples", "path"}, "report shape")
    path = doc["path"]
    require(type(path) is dict and path["source"] == source and path["relay"] == relay
            and path["initial_update"] == frames[1, relay].hex(), "initial registration")
    values = metrics(doc, source, mode)
    full = frames[3, relay]
    tx_bytes, provider_bytes, offline, events = audit_service(
        doc, mode, relay, heads[3].checkpoint.block_hash, full)
    relay_bytes = 0
    controls = doc["controls"]
    for i, (tx, rx) in enumerate(zip(doc["dispatch"], controls, strict=True)):
        require(tx.keys() == {"start_ns", "end_ns", "frame"}, "dispatch fields")
        delta = i == 0 and mode != "full"
        complete = not delta or mode == "cached"
        extra = {}
        if delta:
            raw = bytes.fromhex(tx["frame"])
            check_cache(frames, relay, raw, rx["restored"], complete)
            extra["restored"] = rx["restored"]
        else:
            raw = full
        if i == 0:
            tx_bytes += len(raw)
        relay_bytes += len(raw)
        require(tx["frame"] == rx["frame"] == raw.hex(), "delivered control")
        height = 3 if complete else 2
        expected = dict(frame=raw.hex(), received_ns=rx["received_ns"], verified_ns=rx["verified_ns"],
                        done_ns=rx["done_ns"], reopened=not complete, target=3,
                        contiguous=height, installed=height,
                        guard="ACTIVE" if complete else "UNAVAILABLE", **extra)
        require(encode(expected) == encode(rx), "control state")
    renewals, probes = path["renewals"], path["probes"]
    require(type(renewals) is list and len(renewals) == 2, "route count")
    for item, src in zip(renewals, (source, 3-source)):
        require((item["ms"], item["src"], item["before"]) == (3000, src, 0), "route refresh")
    counts, heights = Counter(), []
    for sample, probe in zip(doc["samples"], probes, strict=True):
        require(sample.keys() == {"start_ns", "sink_ns", "done_ns"}, "sample fields")
        installed = mode != "silent" and sample["start_ns"] >= controls[-1]["done_ns"]
        heights.append(3 if installed else 2)
        counts[probe["outcome"]] += 1
    data = frames11.audit(path, heads, heights, renewal_heights=[2, 2])
    require(counts["SENT"] == data["sink_frames"] and
            counts["UNAVAILABLE"] == data["blocked_before_admission"], "sink replay")
    return dict(source=source, relay=relay, mode=mode, outcomes=dict(counts),
                emitted_octets=tx_bytes, received_octets=provider_bytes+relay_bytes,
                provider_octets=provider_bytes, relay_octets=relay_bytes,
                unserved_octets=offline, queries=len(events),
                observations=len(probes), **values), events


def audit_order(traces, source, events):
    require(len({(p["request_ns"], p["certified_ns"]) for p in traces.values()}) == 1,
            "different issuances")
    cursor = 0
    for mode in MODES if source == 1 else reversed(MODES):
        row = traces[mode]["dispatch"][0]
        require(row["start_ns"] >= cursor, "initial dispatch rotation")
        cursor = row["end_ns"]
        prior = 0
        for request in traces[mode]["service"]:
            require(request["observed_ns"] >= prior, "request pipe order")
            prior = request["decided_ns"]
    for begin, end in sorted(events):
        require(begin >= cursor, "overlapping provider work")
        cursor = end


def verify(root, *, keys, sessions, ids):
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode), "evidence directory")
    sums, profiles, paths = {}, [], []
    before = len(keys), len(sessions), len(ids)

    def load(name):
        raw = regular(root/name, 512*1024)
        doc = json.loads(raw)
        require(type(doc) is dict and encode(doc) == raw, "record encoding")
        sums[name] = digest(raw)
        return doc

    for source in (1, 2):
        history = load(f"chain-{source}.json")
        heads, frames, _, _ = chain(history, source, keys)
        profile = heads[1].profile
        profiles.append(profile.hex())
        traces, events = {}, []
        for mode in MODES:
            doc = traces[mode] = load(f"{source}-{mode}.json")
            path, service = verify_path(doc, source, mode, heads, frames)
            paths.append(path)
            events.extend(service)
            log = doc["path"]
            ids.add(log["stream_id"])
            ids.update(row["id"] for row in log["probes"])
            for i in (2, 5):
                frame = bytes.fromhex(log["setup"][i])
                sessions.add(decode_ethernet(frame, profile)[2].fields["session"])
        audit_order(traces, source, events)
    require(len(set(profiles)) == 2 and
            (len(keys)-before[0], len(sessions)-before[1], len(ids)-before[2]) == (24, 24, 12*77),
            "coverage or reuse")
    require(set(os.listdir(root)) == sums.keys() and all(
        digest(regular(root/name, 512*1024)) == value for name, value in sums.items()), "inventory")
    totals = sum((Counter(row["outcomes"]) for row in paths), Counter())
    return dict(paths=paths, profiles=profiles, sha256=sums, data_probes=sum(totals.values()),
                outcomes=dict(totals), late_sends=sum(len(row["late_offsets_ns"]) for row in paths),
                during_issuance=sum(row["during_issuance"] for row in paths),
                queries=sum(row["queries"] for row in paths),
                reverse_blocked=sum(row["reverse_blocked"] for row in paths),
                withdrawn_sends_after_verification=0, physical_links=False,
                independent_operators=False, public_replay_attests_time=False,
                public_replay_decrypts=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify15.py ABS_EVIDENCE_DIRECTORY")
    try:
        report = verify(Path(sys.argv[1]), keys=set(), sessions=set(), ids=set())
    except (OSError, KeyError, TypeError, IndexError, AttributeError, ValueError, RecursionError,
            InvalidSignature) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(report))
