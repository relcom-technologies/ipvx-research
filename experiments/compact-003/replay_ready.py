"""Recheck the public COMPACT-003 queue trace without secret keys or a network."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-003")]
from read_link import validate, Context, Ed25519PublicKey
from kit import unique
from negotiate import Port, statement, DOMAIN

PROFILE = bytes.fromhex("ca50263d77ecf54c0a1fe4c65434907f7f8d403b32c65745ed0ea066c8acb7fc")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def binary(text):
    check(type(text) is str and len(text) <= 3028, "field size")
    raw = bytes.fromhex(text)
    check(raw.hex() == text, "hex encoding")
    return raw


def mac(n):
    return bytes([2, 0, 0, 0, 0, n])


def trial(row, case):
    src, via, mode, loss = case
    check(set(row) == {"source","via","mode","loss","ready","keys","frames"}, "fields")
    for field, value in zip(("source","via","mode","loss"), case):
        check(type(row[field]) is int and row[field] == value, "trial order")
    for field, size in (("ready",4),("keys",3),("frames",16)):
        check(type(row[field]) is list and len(row[field]) == size, "dimensions")
    dst = 3-src
    path = (src, via, dst, via, src)
    keys = dict(zip(path[:3], row["keys"]))
    pubs = {n: Ed25519PublicKey.from_public_bytes(binary(k)) for n,k in keys.items()}
    check(len(set(keys.values())) == 3, "repeated key")
    support = {n: bool(mode & (1 << i)) for i,n in enumerate(path[:3])}
    ports, contexts, floors = {}, {}, [0]*4
    proofs = activated = encoded = total = full_cost = 0
    messages, packets = set(), set()
    for part in range(4):
        force = False
        for i in range(4):
            x, y = path[i:i+2]
            origin = src if i < 2 else dst
            wire = binary(row["frames"][part*4+i])
            check(wire[:14] == mac(y)+mac(x)+b"\x88\xb5", "direction")
            short = wire[14:18] == b"IXC1"
            check(not short or (part > 0 and support[y]), "unavailable context")
            full = wire[:14]+contexts[i].expand(wire[14:]) if short else wire
            f = validate(dict(source_key=keys[origin], hop_key=keys[x]), full, PROFILE)
            v = f.fields
            check(f.kind == (5 if i < 2 else 6) and v["path"] == path[(i//2)*2:(i//2)*2+3]
                  and v["hop_index"] == i%2 and v["sequence"] > floors[i], "path or sequence")
            floors[i] = v["sequence"]
            check(len(v["ciphertext"]) == (178 if i>=2 else (216 if part<3 else 89)), "size")
            if i == 0:
                request = v["message"], v["request_hash"]
                check(request[0] not in messages, "message reuse")
                messages.add(request[0])
            check((v["message"],v["request_hash"]) == request, "receipt binding")
            if i%2 == 0:
                check(v["packet"] not in packets, "packet reuse")
                packets.add(v["packet"])
                body = v["immutable"]
            check(v["immutable"] == body, "relay changed body")
            c = Context.from_frame(f)
            if part == 0:
                check(any(c.session), "zero session")
                contexts[i] = c
                ports[i] = Port(PROFILE, c.session, mac(x), mac(y), pubs[y], None, enabled=support[x])
            check(c == contexts[i], "context drift")
            expected = ports[i].send(full, part, force_full=force)
            check(wire == expected, "premature or omitted compact record")
            if part == 0:
                ack = binary(row["ready"][i])
                if support[y]:
                    check(len(ack) == 132 and ack[:68] == statement(c.identity, full), "wrong seed")
                    pubs[y].verify(ack[68:], DOMAIN+ack[:68])
                    proofs += 1
                    if not loss & (1 << i):
                        accepted = ports[i].accept(ack, part)
                        check(accepted == support[x], "activation")
                        activated += accepted
                else:
                    check(not ack, "unexpected READY")
            force = not short
            encoded += short
            total += len(wire)
            full_cost += len(full)
    a, b = contexts[0].session, contexts[1].session
    check(a != b and contexts[2].session == b and contexts[3].session == a, "session pairing")
    check(encoded % 3 == 0, "uneven encoding")
    return proofs, activated, encoded, total, full_cost


def replay(path):
    digest = sha256()
    proofs = active = encoded = wire = baseline = 0
    histogram = [0]*5
    with path.open("rb") as stream:
        for index, case in enumerate(product((1,2),(3,4),range(8),range(16)), 1):
            raw = stream.readline(60000)
            check(raw.endswith(b"\n"), f"missing or oversized case {index}")
            digest.update(raw)
            row = json.loads(raw, object_pairs_hook=unique)
            p, a, e, b, full = trial(row, case)
            proofs += p
            active += a
            encoded += e
            wire += b
            baseline += full
            histogram[e//3] += 1
        check(not stream.read(1), "trailing case")
    check((proofs, active, encoded, wire, histogram) ==
          (1024, 256, 276, 8936736, [448, 48, 8, 4, 4]), "matrix totals")
    return dict(cases=index, frames=index*16, compact=encoded, ready=proofs, enabled=active,
                compact_directions=histogram, data_bytes=wire, ready_bytes=132*proofs,
                full_bytes=baseline, trace_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1])), indent=2))
