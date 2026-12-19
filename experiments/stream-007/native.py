"""Opt-in IXO3 control over the STREAM-002 Ethernet circuit and elapsed clock."""
from pathlib import Path
import secrets
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-006"))
from exchange import IXO3Control
from topology import check


class NativeControl(IXO3Control):
    def __init__(self, source, circuit, stack):
        super().__init__(source, circuit, stack)
        self.report["schema"] = "STREAM-007/control/1"

    def wait_round(self):
        time.sleep(1.02)

    def prepare(self, total: int, checksum: bytes) -> tuple[list[dict], int, bytes]:
        stream = secrets.token_bytes(16)
        keys = tuple(secrets.token_bytes(32) for _ in range(4))
        check(len(set(keys)) == 4, "repeated IXO3 content key")
        (_, contexts, _), accepted = self.open_pair(total, checksum, stream, keys)
        lanes = []
        for nodes, context, manifest in zip(self.paths, contexts, accepted, strict=True):
            sessions = [self.session[p] for p in zip(nodes, nodes[1:])]
            lanes.append(dict(nodes=nodes, context=context, data=manifest.data,
                              ack=manifest.ack, sessions=sessions))
        return lanes, accepted[0].total, accepted[0].digest

    def renew(self, index: int) -> int:
        check(type(index) is int and index in (0, 1) and len(self.paths) == 2, "path index")
        nodes = self.paths[index]
        start = self.us()
        self._announce(nodes[::-1])
        self._announce(nodes)
        # Recheck the IXO3 ciphertexts and the separate bulk permissions.
        # Lane 1 carries a 32-byte pair commitment in its receipt.
        self._choose(nodes[0], self.us(), 0, 128+16, via=nodes)
        self._choose(nodes[-1], self.us(), 1, (138, 170)[index]+16, via=nodes[::-1])
        self.report["renewals"].append(dict(index=index, start_us=start, end_us=self.us()))
        return start
