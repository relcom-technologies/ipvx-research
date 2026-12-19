"""Audit the ROUTE-004 tap sequence and the silence before the alternate send."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-003"))
from capture_reader import KINDS, read_trial
from topology import PROFILE, check, path, state
from bcp.core import verify
from bcp.wire import decode_ethernet, digest, signing_inputs


def check_times(decisions, taps, mode, retry_index):
    observed = decisions["observed_us"]
    events = [decisions.get(k) for k in ("kill_confirmed_us", "sent_us", "timeout_us", "retry_us")]
    check(all(type(t) is int and 0 <= t <= 120_000_000 for t in events), "silent event time")
    killed, sent, timeout, retry = events
    first = 292+14  # First primary DATA tap of request 1, after the successful exchange.
    check(observed[first-1] <= sent <= taps[first], "primary send")
    if mode == "data":
        check(observed[first-1] <= killed <= sent, "relay stop before DATA")
    else:
        check(observed[first+6] <= killed <= taps[first+7], "relay stop before receipt")
    # The last tap on the primary is ingress to node 7. There are no intervening
    # records between this tap and the first transmission via the alternate.
    check(killed <= taps[retry_index-1] <= observed[retry_index-1] <= sent+1_000_000
          <= timeout <= retry <= taps[retry_index] <= sent+1_500_000, "timeout or retry order")


def read_silent(directory: Path, source: int, mode: str) -> tuple[dict, list[bytes], list[int]]:
    check(type(source) is int and source in (1, 2) and mode in ("data", "receipt"), "trial")
    primary = path(3, 0, source)
    alternate = path(23, 0, source)
    # Each entry gives the logical request, full signed path and visible hop count.
    segments = [(0, primary, 7), (0, primary[::-1], 7)]
    if mode == "data":
        segments.append((1, primary, primary.index(7)))
    else:
        segments.extend([(1, primary, 7), (1, primary[::-1], primary[::-1].index(7))])
    retry_index = 292+sum(length for _, _, length in segments)
    for j in (1, 2):
        segments.extend([(j, alternate, 7), (j, alternate[::-1], 7)])
    requests = [nodes[0] == source for _, nodes, length in segments for _ in range(length)]
    kinds = {**KINDS, "5": requests.count(True), "6": requests.count(False)}
    decisions, wires, taps = read_trial(directory, source, schema="ROUTE-004/1", kinds=kinds,
                                        cut=[], requests=requests)
    check(decisions.get("mode") == mode, "loss mode")
    check_times(decisions, taps, mode, retry_index)

    messages, packets, keys = {}, set(), set()
    i = 292
    for j, nodes, length in segments:
        for hop in range(length):
            frame = decode_ethernet(wires[i], PROFILE)[2]
            i += 1
            f = frame.fields
            check(f["path"] == nodes and f["hop_index"] == hop, "unexpected hop")
            inputs = signing_inputs(frame)
            if hop == 0:
                identity = f["message"], f["request_hash"]
                check(messages.setdefault(j, identity) == identity, "changed request")
                check(f["packet"] not in packets and f["enc"] not in keys, "repeated packet")
                packets.add(f["packet"])
                keys.add(f["enc"])
                immutable = f["immutable"]
                check(digest(f["ciphertext"]) == f["payload_hash"], "payload hash")
                verify(state().key(nodes[0]), f["source_signature"], inputs["source"])
            check(f["immutable"] == immutable and f["immutable_hash"] == digest(immutable),
                  "changed packet")
            verify(state().key(nodes[hop]), f["signature"], inputs["hop"])
    check(len({m for m, _ in messages.values()}) == 3, "reused message")
    return decisions, wires, taps
