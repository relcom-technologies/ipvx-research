"""Verify one CONTENT-002 result against the request and its Ethernet capture."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

CONTENT = Path(__file__).resolve().parent.parent/"content-001"
_saved_path = sys.path[:]
try:
    sys.path.insert(0, str(CONTENT))
    from verify_content import DOCUMENT, account, active, check, exact, read, unique
    from page_check import verify_page
finally:
    sys.path[:] = _saved_path


def verify(folder: Path, worker: str, case: str, request: str) -> bytes:
    check(worker in ("python", "go") and case in ("page", "cut"), "worker or case")
    check(type(request) is str and re.fullmatch("[0-9a-f]{32}", request)
          and int(request, 16) != 0, "request ID")
    files = {"report.json", "progress.jsonl", case+".pcap"}
    if case == "page":
        files.add("received.html")
    check(not folder.is_symlink() and folder.is_dir() and {f.name for f in folder.iterdir()} == files,
          "unexpected files")

    reference = read(CONTENT/"page.html", 8192)
    check(sha256(reference).hexdigest() == DOCUMENT, "reference page")
    received = read(folder/"received.html", 8192) if case == "page" else b""
    check(case == "cut" or received == reference, "unexpected page")
    report = json.loads(read(folder/"report.json", 65536), object_pairs_hook=unique)
    port = report.get("port_sha256") if type(report) is dict else None
    check(type(port) is str and re.fullmatch("[0-9a-f]{64}", port) and int(port, 16) != 0,
          "worker digest")
    if worker == "python":
        actual = (CONTENT.parent/"bootstrap-006"/"recovery_worker.py").read_bytes()
        check(port == sha256(actual).hexdigest(), "worker revision")

    raw = read(folder/(case+".pcap"), 256*1024)
    packets, decision = verify_page(raw, case, reference)
    check(decision["request"] == request, "request mismatch")
    cases = {case: account(packets, raw, decision)}
    expected = dict(worker=worker, port_sha256=port, profile=active().profile.hex(),
                    links_removed=True, no_ip=True, independent_operators=False,
                    live_finality=False, cases=cases)
    exact(report, expected, "capture or report mismatch")
    progress = read(folder/"progress.jsonl", 65536).splitlines()
    exact([json.loads(line, object_pairs_hook=unique) for line in progress], [cases], "progress mismatch")
    return received
