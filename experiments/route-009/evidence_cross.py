"""Verify paired edits in Python using only the pinned public task."""
from collections import Counter
import json
from pathlib import Path
from struct import unpack_from
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "route-008")]
from evidence_fixture import TASK_ID, compile_policy, history, pinned, registry, take
from profile8 import PEER_LINKS, PROFILE, check, view
from link_verify import FrameChecks
from bcp.wire import Reject


def refuse(observer, at, op, peer, raw, expected):
    # Both maps have immutable keys and values. Count signatures separately.
    before = observer._hellos.copy(), observer._challenges.copy()
    signatures = observer.signatures
    try:
        observer.verify(at, op, peer, raw)
    except Reject as error:
        check(expected == "signature" and error.code == "AUTH_FAILED", "wrong signature outcome")
    except ValueError as error:
        check(expected == "link" and error.args == ("Ethernet direction",), "wrong link outcome")
    else:
        raise ValueError(f"accepted edited {expected}")
    check(before == (observer._hellos, observer._challenges), "refusal changed evidence")
    check(observer.signatures == signatures, "control added a successful signature")


def paired(folder):
    config, stream = pinned(folder)
    _, tables = compile_policy(config)
    seen = {bytes(32)}
    frames, signatures, ports, sources = (Counter() for _ in range(4))
    boots = 0
    for section in range(41):
        start = stream.tell()
        public = registry(stream, tables, seen)
        # Reconstruct the reference view with both key columns from the same
        # task bytes. The device provisioning format omits encryption keys.
        stream.seek(start)
        state = view([[take(stream, 32).hex(), take(stream, 32).hex()] for _ in range(42)])
        check(public[:112] == PROFILE + state.packet.checkpoint.encode(), "registry difference")
        for node in (7, 13):
            observer = FrameChecks(state, node)
            for index, record in enumerate(history(stream)):
                at, op, port, _ = unpack_from(">IBBH", record)
                if op in (0, 1):
                    boots += 1
                    continue
                check(op in (2, 3) and port in (0, 1) and len(record) >= 29, "bad frame event")
                raw, peers = record[8:], PEER_LINKS[node]
                kind = raw[20]
                try:
                    changed = raw[:-1] + bytes([raw[-1] ^ 1])
                    refuse(observer, at, op, peers[port], changed, "signature")
                    if op == 3 and kind == 1:  # Broadcast cannot bind the sending port.
                        changed = raw[:11] + bytes([raw[11] ^ 1]) + raw[12:]
                        refuse(observer, at, op, peers[port], changed, "link")
                        sources[kind] += 1
                    else:
                        refuse(observer, at, op, peers[port ^ 1], raw, "link")
                        ports[kind] += 1
                    before = observer.signatures
                    frame = observer.verify(at, op, peers[port], raw)
                    count = observer.signatures - before
                    expected = 1 + len(frame.fields["path"]) if kind == 4 else 1 + int(kind >= 5)
                    check(count == expected, "wrong original signature count")
                except ValueError as error:
                    raise ValueError(f"section {section+1}, node {node}, event {index}: {error}") from error
                frames[kind] += 1
                signatures[kind] += count
    check(not stream.read(1) and len(seen) == 3445 and boots == 136, "history coverage")
    check(frames == ports + sources and frames.total() == 3853 and set(frames) == set(range(1, 7))
          and set(sources) == {1} and signatures.total() == 10113, "paired coverage")
    return dict(exercise=TASK_ID.hex(), boots=boots, frames=frames.total(), frames_by_kind=frames,
                signatures=signatures.total(), signatures_by_kind=signatures,
                signature_refusals=frames.total(), port_refusals=ports.total(), port_by_kind=ports,
                source_refusals=sources.total(), source_by_kind=sources)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: evidence_cross.py TASK_DIRECTORY")
    print(json.dumps(paired(Path(sys.argv[1])), sort_keys=True))
