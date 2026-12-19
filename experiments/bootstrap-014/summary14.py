"""Produce a CSV for the two captured runs. No new issuance or traffic."""
import csv
from io import StringIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify14 import LIMIT, digest, encode, regular, require, verify


def summarize(binary):
    keys, sessions, ids = set(), set(), set()
    buf = StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(("trial", "withdrawn_source", "relay", "mode", "control_octets",
                     "sent_during_issuance", "sent_after_issuance", "reverse_blocked",
                     "request_to_certificate_us", "certificate_to_receipt_us",
                     "certificate_to_verified_us", "certificate_to_install_us",
                     "certificate_to_refusal_us", "request_to_refusal_us",
                     "last_withdrawn_send_from_request_us", "max_probe_lag_us"))
    for name, file in (("evidence", "review.json"), ("compact", "compact-review.json")):
        root = HERE/name
        report = verify(root, binary, keys=keys, sessions=sessions, ids=ids, compact=name == "compact")
        require(encode(report) == (HERE/file).read_bytes(), "review mismatch")
        for path in report["paths"]:
            source, mode = path["source"], path["mode"]
            filename = f"{source}-{mode}.json"
            raw = regular(root/filename, LIMIT)
            require(digest(raw) == report["sha256"][filename], "changed trace")
            doc = json.loads(raw)
            sink = [sample["sink_ns"] for sample, probe in
                    zip(doc["samples"], doc["path"]["probes"], strict=True)
                    if probe["src"] == source and probe["outcome"] == "SENT"]
            during = sum(doc["request_ns"] <= t < doc["certified_ns"] for t in sink)
            later = len(path["late_offsets_ns"])
            require(during+later == sum(t >= doc["request_ns"] for t in sink), "phase totals")
            elapsed = [path[f"{key}_ns"] for key in ("request_to_certificate",
                       "certificate_to_receipt", "certificate_to_verified",
                       "certificate_to_install", "certificate_to_refusal", "request_to_refusal")]
            elapsed += [max(sink)-doc["request_ns"], path["max_probe_lag_ns"]]
            writer.writerow([name, source, path["relay"], mode, path["control_octets"],
                             during, later, path["reverse_blocked"], *(ns//1000 for ns in elapsed)])
    return buf.getvalue()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: summary14.py ABS_GO_BINARY")
    sys.stdout.write(summarize(Path(sys.argv[1])))
