"""Offline screening of a Sepolia checkpoint candidate for NET-001-L.

The API flags are assertions by the two sources. Header consistency and
agreement do not verify a BLS signature, consensus finality or chain identity.
"""
import re

from adapters.bcp02.codec import beacon_header
from bcp.wire import Reject
from preflight import bundle_contract, checkpoint


GENESIS = 1655733600
MAX_AGE = 14 * 86400
REASONS = frozenset({
    "invalid_format", "root_mismatch", "slot_epoch_mismatch", "repeated_root",
    "zero_checkpoint", "header_not_finalized", "point_not_finalized",
    "header_optimistic", "point_optimistic", "header_not_canonical",
    "future_checkpoint", "stale_checkpoint", "header_root_mismatch", "invalid_bundle",
})
RELATIONS = frozenset({"point_behind", "point_ahead", "same_boundary"})


def _reject(reason):
    return dict(stage="checkpoint_disagreement", reason=reason)


def assess(head, point, previous, utc):
    """Default contract. Both sources must explicitly supply status flags."""
    return _assess(head, point, previous, utc, bundle=False)


def assess_bundle(head, point, previous, utc):
    """Separate proposal. The second service supplies a bundle, not flags."""
    return _assess(head, point, previous, utc, bundle=True)


def _assess(head, point, previous, utc, *, bundle):
    event = checkpoint.check(head, point, previous)
    if event["stage"] != "checkpoint_agreement":
        # The comparison gate validates both integer representations first.
        if event["reason"] == "root_mismatch":
            slot = int(head["data"]["header"]["message"]["slot"])
            boundary = 32 * int(point["data"]["finalized"]["epoch"])
            event["relation"] = ("point_behind" if boundary < slot else
                                 "point_ahead" if boundary > slot else "same_boundary")
        return event

    if event["root"] == "0x" + "00"*32 or event["epoch"] == 0:
        return _reject("zero_checkpoint")
    flags = [(head.get("finalized"), True, "header_not_finalized")]
    if not bundle:
        flags.append((point.get("finalized"), True, "point_not_finalized"))
    flags.append((head.get("execution_optimistic"), False, "header_optimistic"))
    if not bundle:
        flags.append((point.get("execution_optimistic"), False, "point_optimistic"))
    flags.append((head["data"].get("canonical"), True, "header_not_canonical"))
    for value, expected, reason in flags:
        if type(value) is not bool:
            return _reject("invalid_format")
        if value is not expected:
            return _reject(reason)

    if type(utc) is not int or utc < 0:
        return _reject("invalid_format")
    age = utc - (GENESIS + 12 * event["slot"])
    if age < 0:
        return _reject("future_checkpoint")
    if age > MAX_AGE:
        return _reject("stale_checkpoint")

    if bundle and not bundle_contract.complete(point, (utc-GENESIS)//(12*32)):
        return _reject("invalid_bundle")

    # Validate the wire shape first. The shared SSZ verifier reports the same
    # code for a malformed header and for a different computed root.
    header = head["data"]["header"]
    message = header["message"]
    proposer = message.get("proposer_index")
    signature = header.get("signature")
    roots = tuple(message.get(name) for name in ("parent_root", "state_root", "body_root"))
    if (type(message["slot"]) is not str or type(point["data"]["finalized"]["epoch"]) is not str
            or type(proposer) is not str or checkpoint._uint64(proposer) is None
            or not all(map(checkpoint._root, roots))
            or type(signature) is not str or not re.fullmatch(r"0x[0-9a-f]{192}", signature)):
        return _reject("invalid_format")
    try:
        beacon_header(head)
    except Reject:
        return _reject("header_root_mismatch")
    return event
