"""Experimental ROUTE-006 policy and the fixed lab schedule, in microseconds."""
from pathlib import Path
import sys

HERE6 = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE6.parent/"route-005"))
from profile5 import (NOW, PAIRS, PEER_LINKS, PEERS, PROFILE, canonical, check, connection, cost,
                      edge, elapsed, mac, message, owner, payload, public, state_root, view)
from topology import LINKS, PATHS, path

FAIL = {"steady": (), "left": (3,), "right": (22,), "split": (3, 42)}
MODES = tuple(FAIL)
REPORT_DOMAIN = b"IPvX/ROUTE-006/report\0"
HELLO = 100_000
RETRY = 3_200_000
ATTEMPTS = (300_000, 8_200_000, 17_200_000, 23_200_000)
REFRESH = tuple(6_800_000+3_000_000*j for j in range(6))
HALT = 13_600_000
GAP = 6_500_000
END = 27_000_000
SLACK = 250_000


def startup(n):
    return {1: 2_200_000, 2: 2_450_000}.get(n, 100_000+40_000*((37*n) % 43))


def initiates(a, b):
    """Use only the configured port counts and the two public identifiers."""
    return (-len(PEER_LINKS[a]), a) < (-len(PEER_LINKS[b]), b)
