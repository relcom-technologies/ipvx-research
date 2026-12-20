"""Generate comparator input with the repository code for a local self-check."""
from hashlib import sha256
from pathlib import Path
import socket
import sys
from unittest.mock import patch

from kit import ROOT, NAME, encode, materials
sys.path[:0] = [str(ROOT), str(ROOT / "tests/bcp"), str(NAME)]
from bcp.wire import Reject
from fixtures import core_for, receive
from names import Anchor, verify


def answer(case):
    if case["kind"] == "BCP":
        v = dict(case, ethernet_hex=case["ethernet"])
        core = core_for(v)
        try:
            decision = receive(core, v)
            return dict(id=v["id"], code="ACCEPT", action=decision.action)
        except Reject as err:
            return dict(id=v["id"], code=err.code, action="LOCAL_REJECT_NO_APPLICATION_EXECUTION")
        finally:
            core.journal.close()
    h = bytes.fromhex
    anchor = Anchor(h(case["profile"]), h(case["registry"]), h(case["root"]), case["header"])
    n = case["node"]
    nodes = {} if n is None else {h(n["nft"]): (h(n["owner"]), n["epoch"], n["active"])}
    code, record = verify(anchor, h(case["name"]), h(case["proof"]), nodes,
                          now=case["now"], trusted=case["trusted"])
    return dict(id=case["id"], code=code, record=(record or b"").hex())


def run(request):
    with patch.object(socket, "socket", side_effect=AssertionError("network forbidden")):
        return dict(request_sha256=sha256(encode(request)).hexdigest(),
                    answers=[answer(case) for case in request["cases"]])


if __name__ == "__main__":
    with Path(sys.argv[1]).open("xb") as output:
        output.write(encode(run(materials()[0])))
