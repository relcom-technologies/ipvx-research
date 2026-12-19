"""Public parameters of the return-evidence experiment. Times are in microseconds."""
from pathlib import Path
import sys

HERE8 = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE8.parent/"route-007"))
from profile7 import (ATTEMPTS, END, GAP, HALT, HELLO, LINKS, NOW, PAIRS, PATHS, PEERS, PEER_LINKS,
                      PROFILE, REFRESH, REOPEN, RETRY, SLACK, canonical, check, connection, cost,
                      edge, elapsed, initiates, mac, message, path, payload, startup, view)
import profile7

BASE = {"single": "single", "passive": "passive", "cross": "cross",
        "answer": "passive", "both": "single"}
FAIL = {mode: profile7.FAIL[base] for mode, base in BASE.items()}
MODES = tuple(FAIL)
REPORT_DOMAIN = b"IPvX/ROUTE-008/report\0"

# (sender, receiver, wire kind, number of consecutive ingress omissions).
OMIT = {"single": (7, 13, 3, 1), "passive": (13, 7, 3, 1), "cross": (7, 13, 3, 1),
        "answer": (7, 13, 4, 1), "both": (13, 7, 4, 2)}


def ingress(mode, node):
    sender, target, kind, count = OMIT[mode]
    if node != target:
        return {}
    return {"IPVX_LAB_OMIT": f"{sender},{kind},{count}"}


def affected(mode):
    return profile7.affected(BASE[mode])


def best(mode, source, attempt):
    return profile7.best(BASE[mode], source, attempt)
