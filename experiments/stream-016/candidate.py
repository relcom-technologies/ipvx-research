"""Reconstruct the pending fourth relay output in an audited IXB2 retry."""
import hmac
from pathlib import Path
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-014"))
from audit_bulk import ACK, CHUNK, DATA, HEADER, TOTAL, require


def derive(paths, hold, frame):
    """Return Ethernet bytes for ingress five, even when release was refused.

    Opening and bulk replay establish the path keys, sequence history and
    sealed contents. This checks the fourth ingress and computes its output
    without consulting the candidate hash or any subsequent capture.
    """
    require(hold in ("data", "ack"), "IXB2 barrier")
    alt = paths[1]
    if hold == "data":
        nodes, links = alt["nodes"], alt["forward"]
        kind, payload = DATA, CHUNK
        positions = ((TOTAL-2*CHUNK, 1), (TOTAL-CHUNK, 2))
    else:
        nodes, links = alt["nodes"][::-1], alt["reverse"][::-1]
        kind, payload = ACK, 32
        positions = ((TOTAL, 1),)

    require(type(frame) is bytes and len(frame) == 138+payload, "IXB2 retry length")
    position, seq = HEADER.unpack_from(frame, 14)[-2:]
    require((position, seq) in positions, "IXB2 retry position or sequence")

    def prefix(hop):
        eth = pack(">5sB5sBH", b"\x02", nodes[hop+1], b"\x02", nodes[hop], 0x88b6)
        return eth+HEADER.pack(b"IXB2", kind, hop, 2, alt["context"], TOTAL-2*CHUNK, position, seq)

    incoming = prefix(3)
    require(frame.startswith(incoming), "IXB2 fourth ingress")
    require(hmac.compare_digest(frame[-32:], hmac.digest(links[3], frame[:-32], "sha256")),
            "IXB2 ingress MAC")
    body = prefix(4)+frame[len(incoming):-32]
    return body+hmac.digest(links[4], body, "sha256")
