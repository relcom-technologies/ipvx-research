"""Offline review of a proposed L-specific permit. Cannot sign, launch or spend.

The approved trust key and independent review inputs must come from the owner
outside the envelope. Passing this check does not consume a decision slot,
check live deployment identity, or authorize a transaction on its own.
"""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
DOMAIN = b"IPVX BCP02 NET-001-L review v1\0"
PINS = ("source_sha256", "host_image_sha256", "actor_bundle_sha256",
        "stand_plan_sha256", "registry_plan_sha256", "light_binding_sha256")
COSTS = ("max_gas_per_call", "max_fee_per_gas_wei", "max_total_fee_wei")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    need(len(dict(pairs)) == len(pairs), "duplicate field")
    return dict(pairs)


def terms(reviewed):
    """Build the exact bytes for comparison. No default spend or launch time."""
    required = {"run_id", "revision", "not_before", "setup_deadline", "not_after", *PINS, *COSTS}
    need(type(reviewed) is dict and set(reviewed) == required, "incomplete review")
    for field in ("revision", *PINS):
        value = reviewed[field]
        length = 40 if field == "revision" else 64
        need(type(value) is str and len(value) == length and re.fullmatch("[0-9a-f]+", value)
             and int(value, 16) != 0, "missing pin")
    need(type(reviewed["run_id"]) is str and re.fullmatch("[A-Za-z0-9-]{1,64}", reviewed["run_id"]), "run id")
    for field in ("not_before", "setup_deadline", "not_after", *COSTS):
        need(type(reviewed[field]) is int and 0 < reviewed[field] < 2**64, "invalid limit")
    start, ready, end = (reviewed[k] for k in ("not_before", "setup_deadline", "not_after"))
    need(start < ready < end and end-ready <= 7200, "setup and experiment window")
    raw = (HERE / "protocol.json").read_bytes()
    plan = json.loads(raw, object_pairs_hook=unique)
    need(plan["protocol_id"] == "IPVX-BCP02-NET-001-L" and plan["contracts"]["chain_id"] == 11155111
         and plan["transactions"]["total_max"] == 24 and plan["transactions"]["before_window"]["total"] == 21
         and plan["timing"]["state_change_order"] == ["N07b", "N07a", "N06"]
         and plan["limits"]["wall_seconds_max"] == 7200, "different protocol")
    return dict(reviewed, version=1, protocol=plan["protocol_id"], protocol_sha256=sha256(raw).hexdigest(),
                chain_id=11155111, contracts=plan["contracts"]["reg001_run6"], mode="LC",
                transactions_max=24, setup_calls=21, mutation_order=["N07b", "N07a", "N06"],
                production=False, value_wei=0, automatic_retry=False, fresh_recheck_required=True,
                outage="N08 only", one_use=True)


def review(envelope, *, reviewed, public_key, now):
    """Verify canonical, fully scoped owner consent. No use of private keys."""
    need(type(envelope) is bytes and 0 < len(envelope) <= 16384, "envelope size")
    doc = json.loads(envelope, object_pairs_hook=unique)
    need(type(doc) is dict and set(doc) == {"payload", "signature"}, "envelope fields")
    need(all(type(v) is str for v in doc.values()), "envelope encoding")
    raw = b64decode(doc["payload"], validate=True)
    sig = b64decode(doc["signature"], validate=True)
    need(len(raw) <= 8192 and len(sig) == 64, "payload or signature size")
    expected = terms(reviewed)
    need(raw == encode(expected), "review mismatch")
    Ed25519PublicKey.from_public_bytes(public_key).verify(sig, DOMAIN + raw)
    need(type(now) is int and expected["not_before"] <= now < expected["setup_deadline"], "outside setup")
    return sha256(raw + sig).hexdigest()


def reserve_cost(reviewed, *, spent, calls, gas, fee_per_gas):
    """Serial calls only. Include worst-case cost before permitting a reservation."""
    expected = terms(reviewed)
    need(all(type(v) is int for v in (spent, calls, gas, fee_per_gas)), "integer costs")
    need(0 <= calls < 24 and 0 < gas <= expected["max_gas_per_call"]
         and 0 < fee_per_gas <= expected["max_fee_per_gas_wei"], "call limit")
    upper = spent + gas * fee_per_gas
    need(spent >= 0 and upper <= expected["max_total_fee_wei"], "fee budget")
    return upper
