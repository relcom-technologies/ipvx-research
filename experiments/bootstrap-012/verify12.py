"""Audit observed traffic against the authenticated history, never a seed."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-011")]
from chain12 import chain
from verify11 import digest, encode, frames11, regular, require
from cryptography.exceptions import InvalidSignature


MODES = ("direct", "late", "gap")
NO_ROUTE = "NO_AUTHORIZED_ROUTE"
LIMIT = 512*1024


def timeline(times, w, mode):
    """Derive arrivals independently of the driver, including the two reopens."""
    n = w+1
    arrivals = {times[h]: h for h in range(2, 9)}
    if mode == "late":
        arrivals[times[w]+750] = arrivals.pop(times[w])
    if mode == "gap":
        del arrivals[times[w]]
        arrivals.update({times[n]+1: None, times[n]+2: w,
                         times[n]+3: None, times[n]+4: n, times[n]+5: w})
    installed = target = 1
    events = []
    for ms, h in sorted(arrivals.items()):
        if h is None:
            result = "REOPENED"
        else:
            target = max(target, h)
            if h == installed+1:
                installed = h
                result = "INSTALLED"
            else:
                result = "gap" if h > installed else "rollback"
        events.append(dict(ms=ms, height=h, result=result, target=target,
                           contiguous=installed, installed=installed))
    long_gap, = [h for h in range(2, 8) if times[h+1]-times[h] == 5000]
    ticks = set(range(3000, 24001, 1000))
    ticks.update(times[h]+age for h in (w-1, long_gap, 8) for age in (4499, 4500))
    ticks.update((times[w]+749, times[w]+750))
    ticks.update(range(times[n]+1, times[n]+6))
    require(all(row["ms"] in ticks for row in events), "off-grid event")
    return events, sorted(ticks)


def schedule(times, events, ticks, recovery):
    """Derive a route opportunity from the preceding authenticated grant."""
    refreshed = 0
    for ms in ticks:
        current = next(e for e in reversed(events) if e["ms"] <= ms)
        h, target = current["installed"], current["target"]
        age = ms-times[h]
        require(age >= 0, "future update")
        guard = "UNAVAILABLE" if target != h else "EXPIRED" if age >= 4500 else "ACTIVE"
        poll = ms % 1000 == 0 and (not refreshed or ms >= refreshed+4000)
        installed = current["ms"] == ms and current["result"] == "INSTALLED"
        extra = recovery and installed and ms > refreshed+5000
        if guard == "ACTIVE" and (poll or extra):
            refreshed = ms
        yield ms, h, target, guard, refreshed


def verify_path(doc, source, relay, mode, heads, frames, times, selectors, w, *, recovery=False):
    require(doc.keys() == {"events", "samples", "path"}, "report shape")
    expected, ticks = timeline(times, w, mode)
    require(encode(doc["events"]) == encode(expected), "arrivals or reader transitions")
    log = doc["path"]
    require(type(log) is dict and log.get("source") == source and log.get("relay") == relay
            and log.get("initial_update") == frames[1, relay].hex(), "initial registration")
    probes, renewals = log["probes"], log["renewals"]
    require(type(probes) is list and type(renewals) is list, "packet ledgers")
    heights, refresh_heights, samples = [], [], []
    counts, reverse = Counter(), Counter()
    exposed = []
    for ms, h, target, guard, refreshed in schedule(times, expected, ticks, recovery):
        if ms == refreshed:
            for src in (source, 3-source):
                j = len(refresh_heights)
                require(j < len(renewals), "missing route renewal")
                item = renewals[j]
                require((item["ms"], item["src"], item["before"]) == (ms, src, len(heights)),
                        "renewal timing")
                refresh_heights.append(h)
        pair = []
        for src in (1, 2):
            if ms-refreshed > 5000:
                outcome = NO_ROUTE
            else:
                if guard == "ACTIVE":
                    outcome = "POLICY_DENIED" if src == selectors[h] else "SENT"
                else:
                    outcome = guard
                i = len(heights)
                require(i < len(probes), "missing packet")
                item = probes[i]
                require((item["ms"], item["src"], item["outcome"]) == (ms, src, outcome),
                        "packet decision")
                heights.append(h)
            pair.append(outcome)
            counts[outcome] += 1
            if src != source:
                reverse[outcome] += 1
            elif ms >= times[w] and outcome == "SENT":
                require(h < w and target < w, "release after notice")
                exposed.append(ms-times[w])
        samples.append(dict(ms=ms, target=target, contiguous=h, installed=h,
                            guard=guard, decisions=pair))
    require(encode(doc["samples"]) == encode(samples), "sample decisions or clocks")
    checked = frames11.audit(log, heads, heights, renewal_heights=refresh_heights)
    return dict(source=source, relay=relay, mode=mode, queries=len(samples),
                outcomes=dict(counts), still_permitted_direction=dict(reverse),
                exposed_offsets_ms=exposed, **checked)


def verify(root, *, recovery=False):
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode), "evidence directory")
    sums, keys, ids = {}, set(), set()
    deployments, paths = [], []
    counts, reverse = Counter(), Counter()

    def load(name):
        raw = regular(root/name, LIMIT)
        doc = json.loads(raw)
        require(type(doc) is dict and encode(doc) == raw, "record encoding")
        sums[name] = digest(raw)
        return doc

    for source in (1, 2):
        heads, frames, times, selectors = chain(load(f"chain-{source}.json"), source, keys)
        w = min(h for h, flag in selectors.items() if flag)
        deployments.append(dict(source=source, profile=heads[1].profile.hex(),
                                issued_ms=list(times.values()), withdrawal=w))
        for relay in (3, 4):
            for mode in MODES:
                doc = load(f"{source}-{relay}-{mode}.json")
                row = verify_path(doc, source, relay, mode, heads, frames, times, selectors, w,
                                  recovery=recovery)
                paths.append(row)
                counts.update(row["outcomes"])
                reverse.update(row["still_permitted_direction"])
                ids.update(item["id"] for item in doc["path"]["probes"])
                ids.add(doc["path"]["stream_id"])
    require(len(keys) == 24 and len({d["profile"] for d in deployments}) == 2, "shared roots")
    require(len({p["queued_sha256"] for p in paths}) == 12 and
            len(ids) == sum(row["probes"] for row in paths)+12, "reused path or payload")
    require(set(os.listdir(root)) == sums.keys() and all(
        digest(regular(root/name, LIMIT)) == value for name, value in sums.items()),
        "inventory or changed evidence")
    report = dict(deployments=deployments, paths=paths, sha256=sums, outcomes=dict(counts),
                still_permitted_direction=dict(reverse), checks=sum(counts.values()),
                issued_data=sum(row["probes"] for row in paths),
                late_sends=sum(len(p["exposed_offsets_ms"]) for p in paths),
                independent_operators=False, physical_links=False, measured_time=False,
                public_replay_proves_process_order=False)
    if recovery:
        report["refresh_on_recovery"] = True
    return report


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify12.py ABSOLUTE_EVIDENCE_DIRECTORY")
    try:
        report = verify(Path(sys.argv[1]))
    except (OSError, KeyError, TypeError, IndexError, ValueError, RecursionError, InvalidSignature) as exc:
        sys.exit("REJECT: "+str(exc))
    sys.stdout.buffer.write(encode(report))
