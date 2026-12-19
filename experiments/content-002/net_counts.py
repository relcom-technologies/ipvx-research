"""Reduce a private Chromium NetLog to a fixed list of counters."""
import json
from pathlib import Path
import sys


def count(log, *, cold=False):
    types, events = log["constants"]["logEventTypes"], log["events"]
    if len(set(types.values())) != len(types):
        raise ValueError("ambiguous NetLog event types")
    for key in ("DNS_TRANSACTION", "TCP_CONNECT_ATTEMPT", "UDP_CONNECT", "UDP_BYTES_SENT",
                "URL_REQUEST_START_JOB"):
        if type(types[key]) is not int:
            raise ValueError("missing event type")
    labels = {v: k for k, v in types.items()}
    names = ["http://one.lab.invalid/"]*(4 if cold else 3)+[
        "http://missing.lab.invalid/", "http://one.lab.invalid/other"]
    visits, tcp, udp = [], [], []
    dns = named = sent = 0
    for event in events:
        kind, params = labels[event["type"]], event.get("params") or {}
        if kind == "URL_REQUEST_START_JOB" and params.get("url") in names:
            visits.append(params["url"])
        if kind.startswith("DNS_TRANSACTION"):
            dns += 1
            named += int(".lab.invalid" in json.dumps(params))
        if kind == "TCP_CONNECT_ATTEMPT" and "address" in params:
            tcp.append(params["address"])
        if kind == "UDP_CONNECT" and "address" in params:
            udp.append(params["address"])
        if kind == "UDP_BYTES_SENT":
            sent += 1
    if visits != names or len(tcp) < len(names):
        raise ValueError("incomplete browser record")
    return dict(navigations=len(visits), dns_transaction_events=dns,
                named_dns_events=named, tcp_attempts=len(tcp),
                loopback_attempts=sum(a.startswith("127.0.0.1:") for a in tcp),
                udp_connects=len(udp), udp_port_443=sum(a.endswith(":443") for a in udp),
                udp_send_events=sent)


if __name__ == "__main__":
    cold = len(sys.argv) == 3 and sys.argv[-1] == "--cold"
    if len(sys.argv) != 2 and not cold:
        sys.exit("expected a private net log from navigate.mjs [--cold]")
    print(json.dumps(count(json.loads(Path(sys.argv[1]).read_bytes()), cold=cold), sort_keys=True))
