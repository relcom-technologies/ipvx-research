"""Reconstruct local sends and authenticated deliveries from the ROUTE-004 taps."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from silent_reader import read_silent
from verify_mesh import equal, instant, restore_setup
from retry import Flow, response
from mesh import elapsed
from select_path import choose
from topology import check, connection, encrypt, path, payload, tag
from bcp import build
from bcp.core import HPKE
from bcp.wire import digest, hpke_info


def replay(source, mode, d, wires, taps, stack):
    check(set(d) == {"anchor_us", "checkpoint", "frames", "kill_confirmed_us", "killed",
                     "mode", "observed_us", "occupancy", "ordinary", "packets", "profile",
                     "retry_us", "schema", "sent_us", "signal", "source", "timeout_us",
                     "wall_us"}, "decision fields")
    equal([d["killed"], d["signal"]], [7, "SIGKILL"], "wrong fault")
    times = d["observed_us"]
    cores, up, receive, fresh = restore_setup(d, wires, stack)
    forward = (connection(source, 3-source), 1)
    reverse = (connection(3-source, source), 1)
    flow = Flow(cores[source], 3-source, forward)
    schedule = [(0, 5, "NEW"), (0, 6, "RECEIPT")]
    if mode == "data":
        schedule += [(1, 5, "NO_REPLY"), (1, 5, "NEW")]
    else:
        schedule += [(1, 5, "NEW"), (1, 6, "NO_REPLY"), (1, 5, "DUPLICATE")]
    schedule += [(1, 6, "RECEIPT"), (2, 5, "NEW"), (2, 6, "RECEIPT")]
    check(type(d["packets"]) is list and len(d["packets"]) == len(schedule), "exchange count")
    prior = times[291]
    offset = 292
    sent, timeout = d["sent_us"], d["timeout_us"]
    backup = False
    for item, (j, kind, disposition) in zip(d["packets"], schedule, strict=True):
        picked, tx, end = (instant(item[k]) for k in ("picked_us", "sent_us", "end_us"))
        check(prior <= picked <= tx <= taps[offset], "send timing")
        message = tag("message", source, j)
        data = payload(source, j)
        rh = digest(data)
        receipt = kind == 6
        plain = build.receipt_plaintext(source, message, rh, 1) if receipt else data
        a = 3-source if receipt else source
        b = 3-a
        context = dict(up=up(a, False), **elapsed(picked))
        if receipt:
            route = response(cores[a], reverse, request_path, len(plain)+16, **context)
        else:
            del context["monotonic"]
            if j == 1 and backup:
                check(tx == d["retry_us"] and timeout <= picked, "retry time")
                control = choose(cores[a], destination=b, connection=forward, up=up(a, False),
                                 traffic=0, size=224, **elapsed(timeout))
                equal(d["ordinary"], control.nodes, "ordinary selection")
                check(control.nodes == path(3, 0, source), "silent failure became visible")
                route = flow.retry(picked, **context)
            else:
                if j == 1:
                    check(tx == sent, "primary time")
                if j == 2:
                    check(picked < flow.until, "hold expired")
                route = flow.initial(picked, 224, **context)
                flow.start(tx, route.nodes, message, data)
            request_path = route.nodes
        check(route.nodes == path(23 if backup else 3, 0, a), "path ranking")
        equal(item, dict(kind=kind, j=j, path=route.nodes, cost=route.cost, disposition=disposition,
                         picked_us=picked, sent_us=tx, end_us=end), "packet ledger")
        missing = disposition == "NO_REPLY"
        if missing:
            check(prior <= d["kill_confirmed_us"] <= picked, "fault timing")
        hops = route.nodes.index(7) if missing else 7
        for hop in range(hops):
            src, dst = route.nodes[hop:hop+2]
            # At the stalled ingress this replays what the relay could
            # have admitted. No following hop or journal entry is inferred.
            decision = receive(offset, src, dst, kind, "DELIVER" if hop == 6 else "FORWARD")
            f = decision.frame.fields
            check(f["edges"] == route.edges and (f["message"], f["request_hash"]) == (message, rh)
                  and f["issued"] == elapsed(picked)["now"] and f["expires"] == f["issued"]+60,
                  "request binding")
            if hop == 0:
                fresh(f["packet"])
                fresh(f["enc"])
                check(f["session"] == route.session, "wrong initial session")
            if hop < 6:
                check(decision.plaintext is None, "plaintext at transit")
            offset += 1
        check(times[offset-1] <= end, "end time")
        if missing:
            check(dst == 7 and sent+1_000_000 <= end <= timeout, "premature loss")
            # With public test keys decode the prefix only for comparison.
            opened = HPKE.decrypt(f["enc"]+f["ciphertext"], encrypt(b), info=hpke_info(decision.frame))
            check(opened == plain, "partial content")
            check(cores[source].journal.db.execute(
                "SELECT COUNT(*) FROM receipts").fetchone() == (1,), "false completion")
            backup = True
            prior = timeout
        else:
            check(decision.plaintext == plain and decision.disposition == disposition, "endpoint")
            check(end <= flow.pending.sent+(2_000_000 if flow.pending.retry else 1_000_000),
                  "delivery after deadline")
            if receipt:
                check(flow.finish(end, decision), "late confirmation")
            prior = end
    check(offset == len(wires) and flow.pending is None and prior < flow.until and
          prior < times[156]+5_000_000, "incomplete trial or expired path")
    check(cores[source].journal.db.execute("SELECT COUNT(*) FROM receipts WHERE phase=1").fetchone()
          == (3,) and cores[3-source].journal.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()
          == (3,), "delivery totals")
    received = d["packets"][-3]["end_us"]
    return dict(source=source, mode=mode, frames=offset, octets=sum(map(len, wires)),
                wait_us=timeout-sent, retry_us=d["retry_us"]-sent,
                confirmed_us=received-sent, after_timeout_us=received-timeout,
                after_kill_us=received-d["kill_confirmed_us"], first_tap_to_receipt_us=received-taps[306],
                deliveries=3, duplicates=int(mode == "receipt"), receipts=3)


def verify(directory, source, mode):
    d, wires, taps = read_silent(directory, source, mode)
    with ExitStack() as stack:
        return replay(source, mode, d, wires, taps, stack)


def trials():
    for mode in ("data", "receipt"):
        for source, label in enumerate(("a", "b"), 1):
            yield HERE/"evidence"/(label+"-"+mode), source, mode


def inputs():
    # The independent implementation gets clocks, registry reference
    # and frames. No disposition, selected candidate list or expected output.
    cases = []
    for case, source, mode in trials():
        d, _, _ = read_silent(case, source, mode)
        cases.append(dict(source=source, mode=mode, capture=case.name+"/transfer.pcap",
                          sha256=sha256((case/"transfer.pcap").read_bytes()).hexdigest(),
                          receiver=[p[1] for p in d["frames"]], observed_us=d["observed_us"],
                          picked_us=[p["picked_us"] for p in d["packets"]],
                          sent_us=[p["sent_us"] for p in d["packets"]],
                          end_us=[p["end_us"] for p in d["packets"]],
                          anchor_us=d["anchor_us"], kill_confirmed_us=d["kill_confirmed_us"],
                          timeout_us=d["timeout_us"]))
    fixture = HERE.parent/"route-003/evidence/inputs.json"
    return dict(schema="ROUTE-004/replay/1", fixture="experiments/route-003/evidence/inputs.json",
                fixture_sha256=sha256(fixture.read_bytes()).hexdigest(), trials=cases)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        result = [verify(*args) for args in trials()]
    elif sys.argv[1:] == ["inputs"]:
        result = inputs()
    elif len(sys.argv) == 4:
        result = verify(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
    else:
        sys.exit("usage: verify_silent.py [inputs | DIRECTORY SOURCE MODE]")
    print(json.dumps(result, indent=2, sort_keys=True))
