"""Compare two already decoded checkpoint responses without I/O."""
import re


def _field(value, *path):
    for key in path:
        if type(value) is not dict:
            return None
        value = value.get(key)
    return value


def _uint64(value):
    if type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        value = int(value)
    if type(value) is int and 0 <= value < 2**64:
        return value
    return None


def _root(value):
    return type(value) is str and re.fullmatch(r"0x[0-9a-f]{64}", value) is not None


def check(head, point, previous):
    """Return one event. Only checkpoint_agreement supplies a usable root.

    Report only the first failure in this order: invalid format, unequal roots,
    wrong epoch boundary, repeated root. Never copy rejected fields into the event.
    """
    root = _field(head, "data", "root")
    other = _field(point, "data", "finalized", "root")
    slot = _uint64(_field(head, "data", "header", "message", "slot"))
    epoch = _uint64(_field(point, "data", "finalized", "epoch"))

    if not all(map(_root, (root, other, previous))) or slot is None or epoch is None:
        reason = "invalid_format"
    elif root != other:
        reason = "root_mismatch"
    elif slot != epoch * 32:
        reason = "slot_epoch_mismatch"
    elif root == previous:
        reason = "repeated_root"
    else:
        return dict(stage="checkpoint_agreement", root=root, slot=slot, epoch=epoch)
    return dict(stage="checkpoint_disagreement", reason=reason)
