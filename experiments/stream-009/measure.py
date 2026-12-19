"""One serialized control decision per fresh IXO3 pair, without bulk workers."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from revision import RevisionControl, checksum_for, policy
from topology import PROFILE, check, connection, edge, path
from mesh import elapsed
from bcp.wire import Reject

TOTAL = 40_961
LANES = (0, 1)


def probes(lab, mode):
    """Check the selected path and bulk sizes separately from the grant gate."""
    expected = policy.synthetic(lab.source, mode)
    check(len(lab.cores) == 42 and all(c.state == expected for c in lab.cores.values()),
          "core state differs from the registry fixture")
    expected.check(PROFILE, lab.snap.checkpoint, elapsed(lab.us())["now"])
    result = []
    for lane in LANES:
        forward = path((3, 23)[lane], 0, lab.source)
        check(forward == lab.paths[lane], "path change")
        for traffic, nodes in enumerate((forward, forward[::-1])):
            issuer = lab.cores[nodes[0]]
            links = tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))
            allowed = mode != ("data", "ack")[traffic]
            # Read the installed BCP state directly, outside permitted().
            opening_size = 144 if traffic == 0 else (154, 186)[lane]
            bulk_size = 1308 if traffic == 0 else 60
            for size in (opening_size, bulk_size):
                try:
                    rule = connection(nodes[0], nodes[-1])
                    issuer.state.authorize_path(nodes, links, connection=(rule, 1),
                                                traffic=traffic, size=size, max_hops=7)
                except Reject as err:
                    check(err.code == "POLICY_DENIED" and not allowed, "unexpected policy denial")
                else:
                    check(allowed, "withdrawn size still allowed")
            try:
                selected = lab._choose(nodes[0], lab.us(), traffic, opening_size, via=nodes)
            except Reject as err:
                check(not allowed and err.code == "NO_AUTHORIZED_ROUTE", "wrong route refusal")
            else:
                check(allowed and selected.nodes == nodes and selected.edges == links,
                      "unexpected selected path")
            result.append(allowed)
    return result


def grants(lab, revision):
    expires = []
    for index in LANES:
        frames = len(lab.frames)
        until = lab.renew(index)+4_500_000
        check(len(lab.frames) == frames+14 and lab.permitted(index, revision, until),
              "expected a usable renewal")
        expires.append(until)
    return expires


def measure(source, mode):
    with ExitStack() as stack:
        lab = RevisionControl(source, stack)
        checksum = checksum_for(TOTAL)
        lanes, size, accepted = lab.prepare(TOTAL, checksum)
        pair = tuple(lane["context"] for lane in lanes)
        check((size, accepted) == (TOTAL, checksum) and len(lab.frames) == 320 and
              pair == lab.contexts and len(set(pair)) == 2, "opening result")
        check(all(probes(lab, "base")), "base rights")
        old = grants(lab, 1)
        lab.circuit.now += 1_500_000
        check(all(lab.permitted(i, 1, old[i]) for i in LANES), "old grant expired early")
        notice = policy.issue(source, pair, mode)
        check(lab.install(notice) == mode and lab.gate.revision == 2, "signed transition")
        stale = sum(lab.permitted(i, 1, old[i]) for i in LANES)
        check(lab.us() < min(old) and not stale, "stale renewal survived the change")
        rights = probes(lab, mode)
        keep = mode == "keep"
        check(lab.gate.allowed == keep == all(rights), "joint permission")
        refused = 0
        if keep:
            fresh = grants(lab, 2)
            lab.circuit.now = max(old)+1
            check(all(lab.permitted(i, 2, fresh[i]) for i in LANES), "fresh grant lost")
            for lane, until in enumerate(fresh):
                lab.circuit.now = until-1
                check(lab.permitted(lane, 2, until), "last live tick")
                lab.circuit.now += 1
                check(not lab.permitted(lane, 2, until), "grant expiry")
        else:
            for lane in LANES:
                try:
                    lab.renew(lane)
                except ValueError as err:
                    check(str(err) == "withdrawn connection", "unrelated renewal failure")
                    refused += 1
                else:
                    raise ValueError("renewed a withdrawn transfer")
        count = len(lab.report["renewals"])
        check(lab.contexts == pair and count == (4 if keep else 2) and
              len(lab.frames) == 320+14*count, "renewal side effects")
        return dict(source=source, mode=mode, revision=lab.gate.revision, rights=rights,
                    grants=count, new_grants=count-2, frames=len(lab.frames),
                    old_grants_usable=stale, refused_renewals=refused)


def main():
    for source in (1, 2):
        for mode in ("keep", "data", "ack"):
            print(json.dumps(measure(source, mode), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
