"""Print trace totals and release timing for each first-run path."""
import csv
from io import StringIO
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify15 import encode, require, verify


def summarize():
    report = verify(HERE/"evidence", keys=set(), sessions=set(), ids=set())
    require(encode(report) == (HERE/"review.json").read_bytes(), "changed first report")
    buf = StringIO()
    write = csv.writer(buf, lineterminator="\n").writerow
    write(("withdrawn_source", "relay", "mode", "queries", "emitted_octets", "received_octets",
           "provider_octets", "relay_octets", "unserved_octets",
           "sent_during_issuance", "sent_after_issuance", "reverse_blocked",
           "request_to_certificate_us", "certificate_to_verified_us", "certificate_to_install_us",
           "certificate_to_refusal_us", "request_to_refusal_us", "max_probe_lag_us"))
    for row in report["paths"]:
        durations = [row[k+"_ns"] for k in ("request_to_certificate", "certificate_to_verified",
                     "certificate_to_install", "certificate_to_refusal", "request_to_refusal",
                     "max_probe_lag")]
        write((row["source"], row["relay"], row["mode"], row["queries"], row["emitted_octets"],
               row["received_octets"], row["provider_octets"], row["relay_octets"],
               row["unserved_octets"], row["during_issuance"], len(row["late_offsets_ns"]),
               row["reverse_blocked"], *("" if t is None else t//1000 for t in durations)))
    return buf.getvalue()


if __name__ == "__main__":
    sys.stdout.write(summarize())
