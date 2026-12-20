"""Verify one CONTENT-003 bootstrap and its optional CONTENT-002 exchange."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tempfile

HERE = Path(__file__).resolve().parent
_saved_path = sys.path[:]
try:
    # boot_check may already have loaded network.py and restored sys.path.
    sys.path[:0] = [str(HERE), str(HERE.parents[1])] + [
        str(HERE.parent/name) for name in ("content-002", "stack-001", "stack-002",
                                           "compact-001", "route-001")]
    from check_one import active, check, exact, read, unique, verify as verify_one
    from boot_check import records, verify_bootstrap
finally:
    sys.path[:] = _saved_path


def verify_challenges(folders) -> int:
    """Reject reuse of an enrollment nonce anywhere in the supplied histories."""
    seen = set()
    for folder in folders:
        case = ("cut" if (folder/"cut.pcap").exists() else
                "page" if (folder/"page.pcap").exists() else "bad")
        boot = read(folder/"boot.pcap", 32768)
        summary = verify_bootstrap(boot, case)
        frames, _ = records(boot, summary["frames"])
        # IXQ2 ends in a 32-byte nonce. Frame 16, if present, is a fork.
        for invitation in frames[:15:5]:
            nonce = invitation[-32:]
            check(nonce not in seen, "repeated challenge")
            seen.add(nonce)
    return len(seen)


def verify(folder: Path, worker: str, case: str, request: str) -> bytes:
    check(worker in ("python", "go") and case in ("page", "cut", "bad"), "worker or case")
    check(type(request) is str and re.fullmatch("[0-9a-f]{32}", request)
          and int(request, 16) != 0, "request ID")
    files = {"report.json", "progress.jsonl", "boot.pcap"}
    if case != "bad":
        files.add(case+".pcap")
    if case == "page":
        files.add("received.html")
    check(not folder.is_symlink() and folder.is_dir() and {f.name for f in folder.iterdir()} == files,
          "unexpected files")
    boot = read(folder/"boot.pcap", 32768)
    summary = verify_bootstrap(boot, case)
    report = json.loads(read(folder/"report.json", 65536), object_pairs_hook=unique)
    check(type(report) is dict, "report")
    exact(report.pop("bootstrap", None), summary, "bootstrap mismatch")
    exact(report.pop("rejection", None), "ROOT_MISMATCH" if case == "bad" else "", "rejection mismatch")
    progress = read(folder/"progress.jsonl", 65536)

    if case == "bad":
        # No request reached the wire. Only the caller's ID format is checkable.
        port = report.get("port_sha256")
        check(type(port) is str and re.fullmatch("[0-9a-f]{64}", port) and int(port, 16) != 0,
              "worker digest")
        if worker == "python":
            actual = (HERE.parent/"bootstrap-006"/"recovery_worker.py").read_bytes()
            check(port == sha256(actual).hexdigest(), "worker revision")
        exact(report, dict(worker=worker, port_sha256=port, profile=active().profile.hex(),
                           links_removed=True, no_ip=True, independent_operators=False,
                           live_finality=False, cases={}), "rejected report mismatch")
        exact([json.loads(line, object_pairs_hook=unique) for line in progress.splitlines()],
              [{}], "progress mismatch")
        return b""

    # Present the exact data-side inventory to the original strict reader.
    raw = read(folder/(case+".pcap"), 256*1024)
    with tempfile.TemporaryDirectory() as work:
        target = Path(work)
        (target/"report.json").write_text(json.dumps(report, allow_nan=False), encoding="ascii")
        (target/"progress.jsonl").write_bytes(progress)
        (target/(case+".pcap")).write_bytes(raw)
        if case == "page":
            (target/"received.html").write_bytes(read(folder/"received.html", 8192))
        received = verify_one(target, worker, case, request)

    _, issuer = records(boot, summary["frames"])
    _, data = records(raw, report["cases"][case]["frames"])
    check(issuer[14] < data[0], "traffic before bootstrap")
    if case == "cut":
        check(data[-1] < issuer[15], "conflict before final input")
    return received
