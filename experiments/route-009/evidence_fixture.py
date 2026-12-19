"""Compile the pinned signed exercise into public C inputs, without reference answers."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

TASK_ID = bytes.fromhex("be68dc5ec6cb9613d1a3553e73ddbc054a57f93d11e3f6294d7a02b712d0467b")
PROFILE = bytes.fromhex("dc3f5c3689a2552b829e91be633cacbf956fb16ee8f681e4f06a2b8590f238e3")
FILES = ("START.md", "links.md", "registry.json", "parameters.json",
         "wire-format.json", "registry-rules.md", "policy.md")
UTC = 2_000_000_000
NODES = range(1, 43)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, limit):
    require(not path.is_symlink() and path.is_file(), f"expected regular file {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, f"invalid size of {path.name}")
    return data


def pinned(folder):
    docs = {name: read(folder / name, 1 << 20) for name in FILES}
    data = read(folder / "task.bin", 32 << 20)
    digest = sha256()
    for chunk in (*docs.values(), data[32:]):
        digest.update(struct.pack(">I", len(chunk)))
        digest.update(chunk)
    require(data[:32] == TASK_ID == digest.digest(), "unexpected exercise identifier")
    require(data[32:64] == PROFILE, "unexpected profile")
    return json.loads(docs["registry.json"]), io.BytesIO(data[64:])


def compile_policy(config):
    require(config["utc"] == UTC and bytes.fromhex(config["profile"]) == PROFILE, "clock/profile")
    nodes = sorted(config["nodes"], key=lambda n: n["nft"])
    ports = sorted(config["interfaces"], key=lambda n: n["nft"])
    require(len(nodes) == len(ports) == 42, "roster length")
    policy = bytearray(27)  # index 0 unused
    for i, node, port in zip(NODES, nodes, ports, strict=True):
        mac, owner = bytes.fromhex(port["mac"]), bytes.fromhex(node["owner"])
        require(node["nft"] == port["nft"] == i and node["status"] == node["epoch"] == 1
                and node["roles"] == (1 if i <= 2 else 2) and len(mac) == 6 and len(owner) == 20,
                "registration")
        policy.extend(mac + owner + bytes([node["roles"]]))

    edges, connections = (sorted(config[k], key=lambda r: r["rule"])
                          for k in ("edges", "connections"))
    require(len(edges) == 104 and len(connections) == 2, "rule count")
    for item in edges + connections:
        require(item["source"] in NODES and item["destination"] in NODES
                and item["source"] != item["destination"] and len(bytes.fromhex(item["rule"])) == 32
                and item["version"] == item["source_epoch"] == item["destination_epoch"]
                == item["status"] == 1 and item["traffic_mask"] == 7
                and item["max_ciphertext"] == 1500, "inactive or unsupported rule")
    rules = [e["rule"] for e in edges]
    pairs = {(e["source"], e["destination"]) for e in edges}
    require(len(set(rules)) == len(pairs) == 104 and pairs == {(b, a) for a, b in pairs},
            "expected unique bidirectional edges")
    for e in edges:
        policy.extend(bytes.fromhex(e["rule"]) + bytes([e["source"], e["destination"]]))
    for i, c in enumerate(sorted(connections, key=lambda x: x["source"]), 1):
        require(c["source"] == i and c["destination"] == 3 - i and c["max_hops"] == 7
                and sorted(c["allowed_edges"]) == rules, "connection policy")
        policy.extend(bytes.fromhex(c["rule"]))
    common = ("rule", "source", "destination", "version", "source_epoch", "destination_epoch")
    edge_fields = common + ("cost", "max_ciphertext", "traffic_mask", "status")
    conn_fields = common + ("traffic_mask", "max_hops", "max_ciphertext", "status")
    edge_rows = [[e[k] for k in edge_fields] for e in edges]
    conn_rows = [[c[k] for k in conn_fields] + [sorted(c["allowed_edges"])] for c in connections]
    require(len(policy) == 4761, "policy layout")
    return bytes(policy), (nodes, edge_rows, conn_rows)


def take(stream, size):
    data = stream.read(size)
    require(len(data) == size, "truncated event stream")
    return data


def registry(stream, tables, seen):
    nodes, edges, connections = tables
    rows, signing = [], bytearray(32)
    for node in nodes:
        key, enc = take(stream, 32), take(stream, 32)
        for public in (key, enc):
            require(public not in seen, "empty or repeated public key")
            seen.add(public)
        signing.extend(key)
        rows.append([node["nft"], node["owner"], node["epoch"], key.hex(), enc.hex(),
                     node["status"], node["roles"]])
    canonical = json.dumps([rows, edges, connections], separators=(",", ":")).encode("ascii")
    root = sha256(canonical).digest()
    block = sha256(PROFILE + root).digest()
    return PROFILE + struct.pack(">Q32s32sQ", 1, block, root, UTC) + signing


def history(stream):
    count = int.from_bytes(take(stream, 2), "big")
    require(1 <= count <= 1024, "event count")
    records = []
    for _ in range(count):
        head = take(stream, 8)
        size = int.from_bytes(head[6:], "big")
        require(size <= 1514, "oversize frame")
        records.append(head + take(stream, size))
    return records


def load_task(folder):
    config, stream = pinned(folder)
    policy, tables = compile_policy(config)
    sections, seen = [], {bytes(32)}
    for _ in range(41):
        public = registry(stream, tables, seen)
        sections.append((public, [(node, history(stream)) for node in (7, 13)]))
    require(not stream.read(1), "trailing bytes")
    return TASK_ID, policy, sections


def main(folder, output):
    token, policy, sections = load_task(folder)
    output.write(token + policy)
    for public, histories in sections:
        output.write(public)
        for _, records in histories:
            output.write(struct.pack(">H", len(records)))
            output.writelines(records)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: evidence_fixture.py SIGNED_EXERCISE_DIRECTORY > events.bin")
    main(Path(sys.argv[1]), sys.stdout.buffer)
