"""Check both sides of the test listener, the intermediate reports and the wire."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check_one import check, exact, read, unique, verify

ORIGIN = "http://one.lab.invalid/"
ERROR = b"IPvX: conflict. Incomplete document withheld.\n"
MISSING = b"IPvX: unknown name or path.\n"
PORT = "7d36675510bfe4e63e1d69b8fecfad9a92c52b4360fcee41ea6848c39ec23ce1"
SHOTS = "96fc7ed199ce4a75da0b56680964dc3f73d8a44849cc367f1debce1578a00980"


def load(path):
    return json.loads(read(path, 65536), object_pairs_hook=unique)


def replay(folder, seen, worker, *, recorded=False, cold_reader=None):
    cold = cold_reader is not None
    inspect = cold_reader if cold else verify
    jobs = 6 if cold else 5
    bootstrap = 0
    report = load(folder/"browser.json")
    version = report["version"]
    check(isinstance(version, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version), "browser version")
    if recorded:
        check(version == "159.0.8154.108", "recorded browser version")
    history, outcomes = [], []
    frames = 0

    def outcome(step, url, status, request, raw, shot=None):
        outcomes.append(dict(step=step, url=url, status=status, request=request, bytes=len(raw),
                             sha256=sha256(raw).hexdigest(), articles=3 if status == 200 else 0,
                             screenshot=shot, loopback=True, no_store=True))

    shot = report["outcomes"][0]["screenshot"]
    check(isinstance(shot, str) and re.fullmatch("[0-9a-f]{64}", shot), "display digest")
    if recorded:
        png = HERE/"evidence/page.png" if cold else folder.parent/"page.png"
        check(shot == SHOTS and sha256(read(png, 512000)).hexdigest() == shot,
              "recorded screenshot")
        counts = load(folder/"net-counts.json")
        udp = jobs if worker == "python" else jobs-1
        exact(counts, dict(navigations=jobs, tcp_attempts=jobs, loopback_attempts=jobs,
                          dns_transaction_events=0, named_dns_events=0, udp_connects=udp,
                          udp_port_443=udp, udp_send_events=0), "network summary")

    steps = ["first", "interrupted", "reopened"]
    if cold:
        steps.append("untrusted")
    for index, step in enumerate(steps):
        path = folder/step
        cut, bad = step == "interrupted", step == "untrusted"
        case = "bad" if bad else "cut" if cut else "page"
        request = report["history"][index]["request"]
        check(type(request) is str and request not in seen, "missing or repeated ID")
        received = inspect(path, worker, case, request)
        seen.add(request)
        lab = load(path/"report.json")
        if recorded and worker == "go":
            check(lab["port_sha256"] == PORT, "recorded Go decision binary")
        if cold:
            bootstrap += lab["bootstrap"]["frames"]
        if not bad:
            frames += lab["cases"][case]["frames"]
        status = 503 if bad else 409 if cut else 200
        history.append(dict(step=step, request=request, resource="one.lab/", status=status, bytes=len(received)))
        body = b"IPvX: registry proof refused. No data session.\n" if bad else ERROR if cut else received
        outcome(step, ORIGIN, status, request, body, shot if status == 200 else None)

    outcome("name", "http://missing.lab.invalid/", 404, None, MISSING)
    outcome("path", ORIGIN+"other", 404, None, MISSING)
    totals = report["netlog"]["dns_transaction_events_total"]
    check(type(totals) is int and totals >= 0 and (not recorded or totals == 0), "DNS counters")
    expected = dict(worker=worker, version=version, history=history, outcomes=outcomes,
                    netlog=dict(jobs=jobs, dns_transactions_for_test_names=0, dns_transaction_events_total=totals))
    exact(report, expected, "browser or listener mismatch")
    summary = dict(worker=worker, statuses=[r["status"] for r in outcomes], frames=frames,
                   transfers=sum(r["status"] != 503 for r in history),
                   documents=sum(r["status"] == 200 for r in outcomes))
    if cold:
        summary.update(bootstrap=bootstrap, attempts=len(history))
    return summary


def review(directory, *, recorded=False):
    seen = set()
    return [replay(directory/w, seen, w, recorded=recorded) for w in ("python", "go")]


if __name__ == "__main__":
    if len(sys.argv) > 2:
        sys.exit("usage: replay_browser.py [FRESH_EVIDENCE_DIRECTORY]")
    recorded = len(sys.argv) == 1
    print(json.dumps(review(HERE/"evidence" if recorded else Path(sys.argv[1]), recorded=recorded)))
