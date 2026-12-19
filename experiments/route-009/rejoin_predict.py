"""Offline chronology from START.md and PATHS.md. No frame construction."""
import json
from pathlib import Path
import sys


def registry_paths(folder):
    registry = json.loads((folder / "registry.json").read_text())
    edges = {(e["source"], e["destination"]) for e in registry["edges"]
             if e["status"] == 1}
    neighbors = {n["nft"]: [] for n in registry["nodes"] if n["status"] == 1}
    for a, b in sorted(edges):
        if (b, a) in edges and a in neighbors and b in neighbors:
            neighbors[a].append(b)

    def visit(path):
        if path[-1] == 2:
            if len(path) == 8:
                yield path
        elif len(path) < 8:
            for n in neighbors[path[-1]]:
                if n not in path:
                    yield from visit(path + (n,))

    paths = {b: list(visit((1, b))) for b in (3, 23)}
    for b, group in paths.items():
        assert len(group) == 6
        for k, path in enumerate(group):
            assert path == (1, b, b+1+k//2, b+4+k, b+10+k, b+16+k//2, b+19, 2)
    return paths


def predict(primary, backup, origin, mode, timing, kinds):
    rows = []

    def frame(t, a, b, name, arrival=None):
        rows.append([t, t if arrival is None else arrival, a, b, kinds[name]])

    # Ordinary same-time work completes each exchange before the next start.
    def discover(t, path, pairs):
        for i, j in pairs:
            a, b = path[i], path[j]
            frame(t, a, b, "HELLO")
            frame(t, b, a, "CHALLENGE")
            frame(t, a, b, "CONFIRM")

    def traverse(t, path, name, omit_middle=False):
        for index, (a, b) in enumerate(zip(path, path[1:])):
            if omit_middle and index == 3:
                frame(t, a, b, name, -1)
                return b
            frame(t, a, b, name)
        return None

    def announce(t, path):
        # Resolve the unspecified direction order by announcing 1 first.
        traverse(t, path, "ROUTE")
        traverse(t, path[::-1], "ROUTE")

    def request(t, path, sender, omission=None):
        forward = path if path[0] == sender else path[::-1]
        stopped = traverse(t, forward, "DATA", omission == "data")
        if stopped is not None:
            return stopped
        return traverse(t, forward[::-1], "RECEIPT", omission == "receipt")

    endpoints = [(1, 0), (6, 7)]
    interior = [(1, 2), (2, 3), (3, 4), (6, 5)]
    discover(100_000, primary, [endpoints[0], *interior, endpoints[1]])
    discover(100_000, backup, interior)
    discover(1_250_000, backup, endpoints)
    for path in (primary, backup):
        discover(1_250_000, path, [(5, 4)])
    for path in (primary, backup):
        announce(1_500_000, path)
    for sender in (1, 2):
        request(2_000_000, primary, sender)
    stopped = request(2_250_000, primary, origin, mode)
    for block in range(1, 8):
        request(3_250_000 + (block-1)*125_000, backup, origin)
    request(5_250_002, backup, origin)

    # Reboot has no traffic. Each HELLO reaches its peer and triggers a
    # CHALLENGE immediately, but the queue holds its delivery for 100 us.
    index = primary.index(stopped)
    peers = sorted((primary[index-1], primary[index+1]))
    for peer in peers:
        frame(5_775_000, stopped, peer, "HELLO")
        frame(5_775_000, peer, stopped, "CHALLENGE", 5_775_100)
    for peer in peers:
        frame(5_775_100, stopped, peer, "CONFIRM")
        frame(5_775_100, peer, stopped, "ROUTE")

    request(5_875_000, backup, origin)
    if timing == "early":
        announce(6_000_000, primary)
    request(6_125_000, primary if timing == "early" else backup, origin)
    if timing == "late":
        announce(6_750_000, primary)
    request(6_875_000, primary, origin)
    request(7_000_000, primary, 3-origin)
    return rows


def main(folder):
    wire = json.loads((folder / "wire-format.json").read_text())
    kinds = {name: int(code) for code, name in wire["header"]["kinds"].items()}
    paths = registry_paths(folder)
    predictions = {}
    for i in range(6):
        for j in (i, (i+1) % 6):
            for mode in ("data", "receipt"):
                for timing in ("early", "late"):
                    filename = f"{i}-{j}-{mode}-{timing}.json"
                    predictions[filename] = predict(
                        paths[3][i], paths[23][j], 1+(i+j)%2, mode, timing, kinds)
    print(json.dumps(predictions, separators=(",", ":")))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
