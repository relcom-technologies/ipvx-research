"""Public test fixture. Secrets in OPEN are fresh, lab identities are public."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-003"))
from topology import check, path, tag


def assigned(source):
    return tuple(p for base in (3, 23)
                 for a, b in zip(path(base, 0, source), path(base, 0, source)[1:])
                 for p in ((a, b), (b, a)))


def checksum_for(total):
    if total == 1_000_000_000:
        return bytes.fromhex("92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e")
    check(total == 40961, "unknown object")
    return sha256(bytes(i%251 for i in range(total))).digest()


def binding(lanes, index, a, b):
    # Test-only provisioning. Each ordered neighbour pair gets a distinct
    # lab key bound to the exact OPEN and the negotiated BCP session.
    lane = lanes[index]
    ia, ib = map(lane["nodes"].index, (a, b))
    check(abs(ia-ib) == 1, "wrong link")
    scope = lane["context"]+lane["sessions"][min(ia, ib)]
    return sha256(b"IPvX/STREAM-002/lab-link\0"+tag("bulk", a, b)+scope).digest()


def configuration(node, source, lanes, ports, total, checksum, origin):
    fds = []
    config = dict(Node=node, Source=source, Total=total, Hash=checksum.hex(),
                  Origin=origin, Lanes=[])
    for i, lane in enumerate(lanes):
        nodes = lane["nodes"]
        if node not in nodes:
            continue
        pos = nodes.index(node)
        entry = dict(ID=i, Nodes=nodes, Context=lane["context"].hex(), Ports=[])
        if node in (1, 2):
            entry.update(Data=lane["data"].hex(), Ack=lane["ack"].hex())
        for j in (pos-1, pos+1):
            if 0 <= j < 8:
                peer = nodes[j]
                fd = ports[node, peer]
                fds.append(fd)
                entry["Ports"].append(dict(Peer=peer, FD=fd, Send=binding(lanes, i, node, peer).hex(),
                                           Read=binding(lanes, i, peer, node).hex()))
        config["Lanes"].append(entry)
    check(len(fds) == 2, "port scope")
    return config, fds
