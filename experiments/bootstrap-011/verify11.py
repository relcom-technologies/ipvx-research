"""Reconstruct the signed chain and scheduled decisions without the issuer or Reader."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
from struct import pack
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-009")]
import frames11
from verify9 import regular, encode, digest
from bootstrap import BODY, DOMAIN, Pins, require, validate
from audit7 import (provision, enroll, EPOCH, LABELS, RECORD, owner, prove, snapshot, registry,
                    permissions, ether, commitment)


MODES = {"continuous": (), "hidden": (6,), "two-gaps": (5, 8)}
TESTS = (3001, 4499, 4500, 5999, 6000, 7499, 7500, 9000, 10499, 10500, 11999, 12011,
         14999, 15000, 16499, 16500, 18000, 20999, 21011, 23999, 25499, 25500)


def binary(text, size):
    require(type(text) is str and len(text) == 2*size, "field size")
    raw = bytes.fromhex(text)
    require(text == raw.hex(), "hex encoding")
    return raw


def chain(doc, source, keys):
    require(doc.keys() == {"local", "enrollment", "updates"}, "chain fields")
    p = provision.parse(binary(doc["local"], 312))
    raw = binary(doc["enrollment"], 1176)
    pairs = b"".join(raw[i-128:i-64] for i in range(294, 1177, 294))
    roster = b"".join(p.witnesses)+pairs
    rows, _ = enroll(p, roster, raw)
    keys.update(roster[i:i+32] for i in range(0, 384, 32))
    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    proofs = {}
    for label in leaves:
        root, proofs[label] = prove(leaves, label, profile=p.profile, namespace=p.namespace)
    support = pairs+b"".join(proofs.values())
    trust = Pins(p.profile, 0, p.start, p.witnesses)
    heads, frames, prior = {}, {}, p.start
    require(type(doc["updates"]) is list and len(doc["updates"]) == 8, "eight heights")
    for h, entries in enumerate(doc["updates"], 1):
        require(type(entries) is list and len(entries) == 2, "relay updates")
        size = 425 if h == 1 else 361
        left = binary(entries[0], size+578)
        cert = left[22:22+size]
        head = validate(trust, cert)
        mask = (15, 14, 13, 11, 7, 14, 13, 11)[h-1]
        selector = 0 if h <= 5 else source
        withdrawn = [source, 3-source] if selector else None
        state = registry(rows, withdrawn)
        body = BODY.pack(b"IXB1", p.profile, h, EPOCH+3*(h-1), prior, commitment(state),
                         p.namespace, root)
        require(cert[:169] == body+bytes([mask]) and head.identity.hex() == digest(DOMAIN+body),
                "signed history")
        permissions(head, state, p, proofs, withdrawn)
        heads[h] = snapshot(head, state, profile=p.profile, namespace=p.namespace)
        for relay in (3, 4):
            expected = ether(relay)+pack(">4sBBH", b"IXU2", relay, selector, size)+cert+support
            require(expected.hex() == entries[relay-3], "addressed update")
            frames[h, relay] = expected
        prior = head.identity
    return heads, frames


def schedule(frames, relay, mode):
    """Derive expected high-water, contiguous and installed heights from the plan."""
    result = []
    repairs = MODES[mode]
    lost = {h for n in repairs for h in (n-1, n-2)}
    for n in range(2, 9):
        if n in lost:
            continue
        def append(offset, target, tip, installed, outcome, frame):
            via = "live" if not offset else ("copy" if frame else "reopen")
            result.append(dict(ms=3000*(n-1)+offset, via=via, target=target, contiguous=tip,
                               installed=installed, outcome=outcome,
                               frame_sha256=digest(frame) if frame else None))

        full = frames[n, relay]
        if n not in repairs:
            append(0, n, n, n, "INSTALLED", full)
            continue
        append(0, n, n-3, n-3, "gap", full)
        append(1, n, n-3, n-3, "REOPENED", None)
        append(2, n, n-2, n-2, "INSTALLED", frames[n-2, relay])
        append(3, n, n-1, n-1, "INSTALLED", frames[n-1, relay])
        append(4, n, n, n-1, "support length", full[:-1])
        append(5, n, n, n-1, "REOPENED", None)
        append(6, n, n, n, "INSTALLED", full)
        append(7, n, n, n, "rollback", frames[n-1, relay])
    return result


def path(doc, source, relay, mode, heads, frames):
    require(doc.keys() == {"events", "path"}, "report shape")
    expected = schedule(frames, relay, mode)
    require(encode(doc["events"]) == encode(expected), "update sequence or store state")
    log = doc["path"]
    require(type(log) is dict and log.get("source") == source and log.get("relay") == relay
            and log.get("initial_update") == frames[1, relay].hex(), "initial registration")
    repairs = {3000*(n-1)+offset for n in MODES[mode] for offset in range(8)}
    ticks = sorted(set(TESTS) | repairs)
    refresh = ((3000, 7499, 10499, 15010, 19500, 24000) if mode == "hidden"
               else (3000, 7499, 12010, 16499, 21010))
    probes, renewals = log.get("probes"), log.get("renewals")
    require(type(probes) is list and len(probes) == len(ticks)*2
            and type(renewals) is list and len(renewals) == len(refresh)*2, "event count")
    renewal_heights = []
    for event, (ms, src) in zip(renewals, ((t, s) for t in refresh for s in (source, 3-source))):
        require(type(event) is dict and (event["ms"], event["src"], event["before"])
                == (ms, src, 2*sum(t < ms for t in ticks)), "route refresh")
        state = next(e for e in reversed(expected) if e["ms"] <= ms)
        h = state["installed"]
        require(h == state["target"] == state["contiguous"] and
                0 <= ms-1000*(heads[h].checkpoint.timestamp-EPOCH) < 4500, "inactive refresh")
        renewal_heights.append(h)
    heights, counts, exposed = [], Counter(), []
    for i, ms in enumerate(ticks):
        state = next(e for e in reversed(expected) if e["ms"] <= ms)
        h = state["installed"]
        at = 1000*(heads[h].checkpoint.timestamp-EPOCH)
        for j, src in enumerate((source, 3-source)):
            if h != state["target"]:
                verdict = "UNAVAILABLE"
            elif ms >= at+4500:
                verdict = "EXPIRED"
            elif h >= 6 and src == source:
                verdict = "POLICY_DENIED"
            else:
                verdict = "SENT"
            item = probes[2*i+j]
            require(type(item) is dict and (item["ms"], item["src"], item["outcome"])
                    == (ms, src, verdict), "probe timing or outcome")
            counts[verdict] += 1
            if ms >= 15000 and src == source and verdict == "SENT":
                exposed.append(ms)
            heights.append(h)
    checked = frames11.audit(log, heads, heights, renewal_heights=renewal_heights)
    return dict(source=source, relay=relay, mode=mode, outcomes=dict(counts),
                unseen_withdrawal_ms=exposed, repairs=len(MODES[mode]), **checked)


def verify(root):
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode), "evidence directory")
    sums, keys, paths, deployments, ids, totals = {}, set(), [], [], set(), Counter()

    def load(name):
        raw = regular(root/name, 512*1024)
        obj = json.loads(raw)
        require(type(obj) is dict and encode(obj) == raw, "record encoding")
        sums[name] = digest(raw)
        return obj

    for source in (1, 2):
        heads, frames = chain(load(f"chain-{source}.json"), source, keys)
        deployments.append(dict(source=source, profile=heads[1].profile.hex(),
                                heads=[s.checkpoint.block_hash.hex() for s in heads.values()]))
        for relay in (3, 4):
            for mode in MODES:
                doc = load(f"{source}-{relay}-{mode}.json")
                row = path(doc, source, relay, mode, heads, frames)
                totals.update(row["outcomes"])
                paths.append(row)
                ids.update(i["id"] for i in doc["path"]["probes"])
                ids.add(doc["path"]["stream_id"])
    require(len(keys) == 24 and len({d["profile"] for d in deployments}) == 2, "shared roots")
    require(len({p["queued_sha256"] for p in paths}) == 12 and len(ids) == sum(totals.values())+12,
            "reused path or payload")
    require(set(os.listdir(root)) == sums.keys() and all(
        digest(regular(root/name, 512*1024)) == value for name, value in sums.items()),
        "inventory or changed evidence")
    return dict(deployments=deployments, paths=paths, outcomes=dict(totals), sha256=sums,
                distinct_application_ids=len(ids), independent_operators=False, physical_links=False,
                real_time_verified=False, public_replay_proves_process_order=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify11.py ABSOLUTE_EVIDENCE_DIRECTORY")
    try:
        report = verify(Path(sys.argv[1]))
    except (OSError, KeyError, TypeError, ValueError, RecursionError, InvalidSignature) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(report))
