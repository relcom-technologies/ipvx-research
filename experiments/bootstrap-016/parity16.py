"""Compare the Python and Go H4 readers on fresh, offline inputs."""
import json
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rotation16 import _issue, _public, _state, make, verify_fourth
from bootstrap import DOMAIN, digest
from network import commitment

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"bootstrap-014"))
from chain14 import chain


def inputs(doc, source, replacement):
    history = {k: doc[k] for k in ("local", "enrollment", "updates")}
    _, frames, _, _ = chain(history, source, set())
    relay = source+2
    pin = digest(_public(replacement))
    if pin.hex() != doc["pin"]:
        raise ValueError("fixture pin")
    return (bytes.fromhex(doc["local"]), relay, pin, frames[3, relay],
            bytes.fromhex(doc["fourth"]))


def cases(source):
    doc, actors, replacement = make(source)
    local, relay, pin, old, raw = inputs(doc, source, replacement)
    yield "fresh", True, (local, relay, pin, old, raw)
    yield "wrong relay", False, (local, 7-relay, pin, old, raw)
    yield "old pin", False, (local, relay, digest(_public(actors[relay])), old, raw)
    yield "changed proof", False, (local, relay, pin, old, raw[:-1]+bytes([raw[-1] ^ 1]))

    # make() discards the witnesses. Issue a second valid history locally
    # so the negative statements below can carry three valid signatures.
    witnesses = tuple(Ed25519PrivateKey.generate() for _ in range(4))
    doc = _issue(source, actors, witnesses, replacement)
    local, relay, pin, old, raw = inputs(doc, source, replacement)
    yield "signed baseline", True, (local, relay, pin, old, raw)

    def signed(body, support=raw[383:], approved=pin):
        signatures = b"".join(witnesses[i].sign(DOMAIN+body) for i in (0, 1, 3))
        return local, relay, approved, old, raw[:22]+body+raw[190:191]+signatures+support

    yield "signed wrong predecessor", False, signed(raw[22:74]+digest(old)+raw[106:190])
    pairs = [raw[i:i+64] for i in range(383, 639, 64)]
    for label, change in (
        ("wrong epochs", dict(epochs=[1]*4)),
        ("other direction", dict(withdrawn=[3-source, source])),
        ("old schema", dict(schema="STACK-001")),
    ):
        state = _state(pairs, source, rotated=True)
        state.update(change)
        yield label, False, signed(raw[22:106]+commitment(state)+raw[138:190])

    # An approved pair cannot reuse even one of the retiring keys.
    pairs[relay-1] = _public(actors[relay])[:32]+pairs[relay-1][32:]
    state = _state(pairs, source, rotated=True)
    yield "reused signing key", False, signed(
        raw[22:106]+commitment(state)+raw[138:190], b"".join(pairs)+raw[639:], digest(pairs[relay-1]))


def check(binary, fields, valid):
    local, relay, pin, old, raw = fields
    try:
        result = verify_fourth(*fields)
    except ValueError:
        python = (1, b"", b"REJECT\n")
    else:
        python = (0, bytes([result.nodes[relay].epoch])+result.checkpoint.block_hash, b"")
    child = subprocess.run([binary], input=local+bytes([relay])+pin+old+raw,
                           capture_output=True, timeout=5)
    go = child.returncode, child.stdout, child.stderr
    expected = (0, b"\x02"+digest(DOMAIN+raw[22:190]), b"") if valid else (1, b"", b"REJECT\n")
    return python == go == expected


def main(binary):
    counts = dict(accepted=0, rejected=0)
    for source in (1, 2):
        for label, valid, fields in cases(source):
            if not check(binary, fields, valid):
                raise ValueError(f"H4 parity failed for source {source}, {label}")
            counts["accepted" if valid else "rejected"] += 1
    print(json.dumps(dict(relays=[3, 4], **counts), separators=(",", ":")))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: parity16.py PATH_TO_FOURTH16")
    main(Path(sys.argv[1]).resolve(strict=True))
