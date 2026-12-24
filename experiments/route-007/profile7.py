"""ROUTE-007 reuses the ROUTE-006 clock and fixture. Only the restart policy changes."""
from pathlib import Path
import sys

HERE7 = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE7.parent/"route-006"))
from profile6 import (ATTEMPTS, END, GAP, HALT, HELLO, LINKS, NOW, PAIRS, PATHS, PEERS, PEER_LINKS,
                      PROFILE, REFRESH, RETRY, SLACK, canonical, check, connection, cost, edge,
                      elapsed, initiates, mac, message, path, payload, startup, view)

FAIL = {"single": (7,), "passive": (13,), "cross": (7, 13), "shared": (4, 5), "branch": (3, 4)}
MODES = tuple(FAIL)
REOPEN = 400_000
REPORT_DOMAIN = b"IPvX/ROUTE-007/report\0"


def affected(mode):
    return {pair for pair in LINKS if set(pair).intersection(FAIL[mode])}


def best(mode, source, attempt):
    unavailable = set(FAIL[mode]) if attempt == 2 else set()
    options = []
    if attempt:
        for nodes in PATHS:
            if source == 2:
                nodes = nodes[::-1]
            if unavailable.isdisjoint(nodes):
                total = sum(cost(a, b) for a, b in zip(nodes, nodes[1:]))
                options.append((total, nodes))
    price, nodes = min(options, default=(0, ()))
    return list(nodes), price, len(options)
