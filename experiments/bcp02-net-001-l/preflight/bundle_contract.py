"""An explicitly selected, proposed second-source response contract.

Only the first source asserts header status. The witness reports an ordered
bundle of three checkpoints. It makes no statement about execution optimism.
"""
from hashlib import sha256
import json
from pathlib import Path

from preflight import checkpoint, launch


MANIFEST = Path(__file__).with_name("two-source-bundle.json")
SHA256 = "065d17a6634428f3cf7a1d76c8c753f624f00894b0f3b7f7dc1c35798496fc41"
ORDER = ("finalized", "previous_justified", "current_justified")


def verify(requested, protocol):
    """Pin the operator's prior selection before contacting either provider."""
    if type(requested) is not str or requested != SHA256:
        raise launch.Refused("unknown_checkpoint_contract")
    raw = MANIFEST.read_bytes()
    if sha256(raw).hexdigest() != requested:
        raise launch.Refused("checkpoint_contract_changed")
    plan = json.loads(raw)
    if (plan["reg_protocol_sha256"] != launch.REG_DIGEST
            or protocol["helios"]["checkpoint_sources"] != plan["sources"]
            or tuple(plan["order"]) != ORDER):
        raise launch.Refused("checkpoint_contract_changed")
    return plan["id"]


def complete(value, now_epoch):
    """Match the exact data-only representation, with chronological pairs.

    Refuse partial metadata, conflicting same-epoch roots, non-canonical
    decimals, null checkpoints and future epochs. No recovery by parsing the
    same response as a different dialect.
    """
    if type(value) is not dict or set(value) != {"data"}:
        return False
    points = value["data"]
    if type(points) is not dict or set(points) != set(ORDER):
        return False
    last_epoch, last_root = 0, None
    for name in ORDER:
        pair = points[name]
        if type(pair) is not dict or set(pair) != {"epoch", "root"}:
            return False
        raw, root = pair["epoch"], pair["root"]
        epoch = checkpoint._uint64(raw)
        if (type(raw) is not str or epoch is None or not 0 < epoch <= now_epoch
                or not checkpoint._root(root) or int(root, 16) == 0
                or epoch < last_epoch or (epoch == last_epoch and root != last_root)):
            return False
        last_epoch, last_root = epoch, root
    return True
