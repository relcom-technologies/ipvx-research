"""Audit the two founding groups and all eight pre-session refusals."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify_local import BINARY, bounded, parse, need, unique
from verify_live import EPOCH, PEERS, Pins, Port, mac, accept, question, registration, records, registry, snapshot
from bcp.wire import Reject, decode_ethernet, digest, signing_inputs
from network import LINKS


def review(r, local, relays, issuer, data):
    need(r["schedule"] == "STACK-010-SPLIT" and r["go_binary_sha256"] == BINARY and
         r["independent_operators"] is False and r["live_finality"] is False and
         r["links_removed"] is True and r["languages"] ==
         {"1": "go", "2": "python", "3": "go", "4": "python"}, "scope")
    files = (local, relays)
    groups = tuple(map(parse, files))
    need(local[:56] == relays[:56] and local[184:] == relays[184:] and
         groups[0].profile != groups[1].profile and
         not set(groups[0].witnesses).intersection(groups[1].witnesses), "split inputs")
    boot = r["bootstrap"]
    frames, stamps = records(issuer, 12)
    need(boot["frames"] == 12 and boot["sha256"] == digest(issuer).hex() and
         boot["octets"] == sum(map(len, frames)) and
         boot["pins"] == {str(n):groups[0].devices[n-1].hex() for n in PEERS}, "issuer report")
    nonces, rows, counts = set(), [], {}
    for i, n in enumerate(PEERS):
        p = groups[i//2]
        request, response = frames[i*2:i*2+2]
        nonce = question(n, request, expected_profile=p.profile)[-32:]
        need(nonce not in nonces, "repeated challenge")
        nonces.add(nonce)
        rows.append(registration(n, request, p.devices[i], response, expected_profile=p.profile))
        counts[f"ibc{n}"] = [1, len(response), 2, len(request)+len(frames[8+i]), 0, 0]
        counts[f"iba{n}"] = [2, counts[f"ibc{n}"][3], 1, len(response), 0, 0]
    need(counts == boot["counters"], "issuer counters")
    states, labels = {}, []
    with tempfile.TemporaryDirectory() as work:
        for i, n in enumerate(PEERS):
            p = groups[i//2]
            pins = Pins(p.profile, 0, p.start, p.witnesses)
            with closing(Port(Path(work)/str(n), pins, provision=True)) as port:
                bundle = accept(port, n, frames[8+i], now=EPOCH, trusted=True, namespace=p.namespace)
                head = port.current(now=EPOCH, trusted=True)
                need(head.height == 1 and head.timestamp == EPOCH and bundle["registry"] == registry(rows),
                     "initial state")
                states[n] = snapshot(head, bundle["registry"], profile=p.profile, namespace=p.namespace)
                if i%2 == 0:
                    labels.append(dict(profile=p.profile.hex(), local_sha256=digest(files[i//2]).hex(),
                                       head=head.identity.hex()))
                need(head.identity.hex() == labels[-1]["head"], "group agreement")
    need(labels == r["profiles"], "reported profiles")
    pairs = tuple(pair for a,b in LINKS for pair in ((a,b),(b,a)))
    hellos, times = records(data, 8)
    need(times[0] >= stamps[-1] and sha256(data).hexdigest() == r["pcap_sha256"], "data capture")
    need(r["refusals"] == [[a,b,"PROFILE_MISMATCH"] for a,b in pairs], "local refusal")
    counts = {}
    for (a,b), raw in zip(pairs, hellos, strict=True):
        source, target = states[a], states[b]
        dst, src, frame = decode_ethernet(raw, source.profile)
        f = frame.fields
        node = source.nodes[a]
        need(dst == bytes([255])*6 and src == mac(a) and frame.kind == 1 and f["node"] == a and
             f["mac"] == src and f["roles"] == node.roles and f["epoch"] == node.epoch and
             f["checkpoint"] == source.checkpoint and any(f["nonce"]) and f["nonce"] not in nonces,
             "sender identity")
        nonces.add(f["nonce"])
        Ed25519PublicKey.from_public_bytes(node.signing_key).verify(f["signature"], signing_inputs(frame)["hello"])
        try:
            decode_ethernet(raw, target.profile)
        except Reject as err:
            need(err.code == "PROFILE_MISMATCH", "refusal reason")
        else:
            raise ValueError("foreign profile accepted")
        counts[f"ix{a}{b}"] = [1, len(raw), 1, len(raw), 0, 0]
    need(r["link_deltas"] == counts, "data counters")
    return dict(issuer_frames=len(frames), signed_hellos=len(hellos), profile_mismatches=len(pairs),
                other_frames=0, independent_operators=False, live_finality=False)


def verify(directory):
    report = json.loads(bounded(directory/"report.json", 65536), object_pairs_hook=unique)
    return review(report, bounded(directory/"local.bin", 312), bounded(directory/"relays.bin", 312),
                  bounded(directory/"boot.pcap", 19000), bounded(directory/"transfer.pcap", 12300))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_split.py DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])), indent=2))
