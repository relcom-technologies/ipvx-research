"""Reconstruct the request, reply and acknowledgements from two PCAPs."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stack-013")]
from verify_gate import account, active, check, exact, unique
from page_check import verify_page

DOCUMENT = "19fa8e0887596976fd5aa94216171aa2a42754756fe85a5f309352ab1dad3ed8"


def read(path, limit):
    check(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit,
          "missing or unbounded file")
    return path.read_bytes()


def verify(folder, worker):
    check(worker in ("python", "go"), "unknown worker")
    files = {"page.pcap", "cut.pcap", "report.json", "received.html"}
    check({f.name for f in folder.iterdir()} in (files, files | {"progress.jsonl"}), "unexpected files")
    page = read(HERE/"page.html", 8192)
    check(sha256(page).hexdigest() == DOCUMENT and page == read(folder/"received.html", 8192),
          "unexpected page")
    report = json.loads(read(folder/"report.json", 65536), object_pairs_hook=unique)
    port = report["port_sha256"]
    check(type(port) is str and len(port) == 64 and bytes.fromhex(port).hex() == port and
          any(bytes.fromhex(port)), "worker digest")
    if worker == "python":
        actual = (HERE.parent/"bootstrap-006"/"recovery_worker.py").read_bytes()
        check(port == sha256(actual).hexdigest(), "worker revision")
    target = dict(worker=worker, port_sha256=port, profile=active().profile.hex(),
                  links_removed=True, no_ip=True, independent_operators=False,
                  live_finality=False, cases={})
    cases = target["cases"]
    for case in ("cut", "page"):
        raw = read(folder/(case+".pcap"), 256*1024)
        packets, decision = verify_page(raw, case, page)
        cases[case] = account(packets, raw, decision)
    check(cases["cut"]["decisions"]["request"] != cases["page"]["decisions"]["request"],
          "request reuse")
    exact(report, target, "capture or report mismatch")
    if (folder/"progress.jsonl").exists():
        rows = [json.loads(row, object_pairs_hook=unique)
                for row in read(folder/"progress.jsonl", 65536).splitlines()]
        exact(rows, [{k: v} for k, v in cases.items()], "progress mismatch")
    return dict(worker=worker, sha256=DOCUMENT, page_bytes=len(page),
                frames={k: v["frames"] for k, v in cases.items()},
                octets={k: v["octets"] for k, v in cases.items()})


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify_content.py DIRECTORY python|go")
    print(json.dumps(verify(Path(sys.argv[1]), sys.argv[2]), sort_keys=True))
