"""Read-only, post-run NET-001-L audit. No writer, signer or RPC.

The reviewer supplies the detached journal tip, approved review inputs,
public key, runtime recheck and LC checkpoints, submission hashes and
four independently checked report digests outside the proof bundle.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from decision import check_copy, digest, fresh
from review import encode, need, reserve_cost, review, terms, unique

ROOT = Path(__file__).resolve().parents[2]
STAGES = ("setup", "N07b", "N07a", "N06")
MAX_SAFE = 2**53-1


def registry_plan(run_id, wallets, keys):
    """Proposed public preimage of registry_plan_sha256 in the L review."""
    need(type(wallets) is dict and set(wallets) == {"W1", "W2"}, "wallet roles")
    for address in wallets.values():
        need(type(address) is str and re.fullmatch("0x[0-9a-f]{40}", address)
             and int(address, 16), "wallet address")
    need(wallets["W1"] != wallets["W2"], "two test payers")
    need(type(keys) is dict and set(keys) == {"A", "R", "B", "rotatedA"}, "key roles")
    words = set()
    for pair in keys.values():
        need(type(pair) is list and len(pair) == 2, "key pair")
        for key in pair:
            need(type(key) is str and re.fullmatch("0x[0-9a-f]{64}", key)
                 and int(key, 16), "public key")
            words.add(key)
    need(len(words) == 8, "distinct public keys")
    return dict(version=1, run_id=run_id, wallets=dict(wallets),
                public_keys={k: list(v) for k, v in keys.items()})


def anchor(point, now):
    need(type(now) is int and 0 < now <= MAX_SAFE, "observation time")
    encoded = fresh(point, now)
    need(point.number <= MAX_SAFE and 0 < point.timestamp <= MAX_SAFE, "checkpoint range")
    return encoded, dict(chainId=11155111, blockNumber=point.number, blockHash="0x"+digest(point.block_hash),
                         stateRoot="0x"+digest(point.state_root), timestamp=point.timestamp)


def prepare(raw, *, tip, envelope, reviewed, public_key, binding, checked, observations,
            submissions, wallets, keys):
    """Replay the complete accounting from byte zero. Do not reopen a Decision."""
    rows = check_copy(raw, tip)
    need(len(rows) == 53 and type(observations) in (tuple, list) and len(observations) == 4
         and type(submissions) in (tuple, list) and len(submissions) == 24, "incomplete audit")
    limits = terms(reviewed)
    need(digest(binding) == limits["light_binding_sha256"], "light binding")
    plan = registry_plan(limits["run_id"], wallets, keys)
    need(sha256(encode(plan)).hexdigest() == limits["registry_plan_sha256"], "registry plan")
    last_time = limits["not_before"]
    need(limits["not_after"] <= MAX_SAFE, "clock range")
    i = 0

    def take(event, **fields):
        nonlocal i, last_time
        row = rows[i]
        now = row.get("utc")
        need(type(now) is int and last_time <= now < limits["not_after"], "time window")
        expected = dict(previous=row["previous"], sequence=i, event=event, utc=now, **fields)
        need(encode(row) == encode(expected), "journal fields")
        last_time = now
        i += 1
        return row

    now = rows[0].get("utc")
    permit = review(envelope, reviewed=reviewed, public_key=public_key, now=now)
    recheck, initial = anchor(checked, now)
    take("claim", permit=permit, recheck=recheck)
    previous = checked
    anchors, pairs = [], []
    spent = 0
    seen = set()
    for n, submitted in enumerate(submissions, 1):
        stage = STAGES[max(0, n-21)]
        tx = digest(submitted)
        need(tx not in seen, "duplicate submission")
        seen.add(tx)
        gas, fee = (rows[i].get(k) for k in ("gas", "fee_per_gas"))
        upper = reserve_cost(reviewed, spent=spent, calls=n-1, gas=gas, fee_per_gas=fee)
        reserved = take("reserve", call=n, stage=stage, transaction=tx, gas=gas,
                        fee_per_gas=fee, upper_wei=upper)
        need((stage == "setup") == (last_time < limits["setup_deadline"]), "stage window")
        if n == 1:
            fresh(checked, last_time)
        used, price, receipt = (rows[i].get(k) for k in ("gas_used", "gas_price", "receipt"))
        need(type(used) is int and type(price) is int and 0 < used <= gas and 0 <= price <= fee,
             "receipt cost")
        need(type(receipt) is str and re.fullmatch("[0-9a-f]{64}", receipt)
             and int(receipt, 16), "receipt digest")
        before = spent
        spent += used*price
        included = take("included", transaction=tx, receipt=receipt, gas_used=used,
                        gas_price=price, spent_wei=spent)
        need(stage != "setup" or last_time < limits["setup_deadline"], "setup deadline")
        # No JSON double conversion for fee limits or costs.
        pairs.append(dict(reserve=dict(reserved, gas=str(gas), fee_per_gas=str(fee), upper_wei=str(upper)),
                          included=dict(included, gas_used=str(used), gas_price=str(price), spent_wei=str(spent)),
                          spentBefore=str(before)))
        if n >= 21:
            point, evidence = observations[n-21]
            encoded, block = anchor(point, rows[i].get("utc"))
            need(point.number > previous.number and point.timestamp > previous.timestamp
                 and point.block_hash != previous.block_hash, "checkpoint did not advance")
            take("observed", stage=stage, checkpoint=encoded, evidence=digest(evidence))
            need(stage != "setup" or last_time < limits["setup_deadline"], "setup observation")
            anchors.append(dict(stage=stage, block=block, observed=last_time))
            previous = point
    need(i == len(rows), "trailing entries")
    return dict(plan=plan, deployment=limits["contracts"], initial=initial, anchors=anchors, pairs=pairs)


def audit(raw, proofs, **external):
    """Check all transaction and receipt paths. Never authorize another call."""
    request = prepare(raw, **external)
    need(type(proofs) is bytes and 0 < len(proofs) <= 16*1024*1024, "proof size")
    paths = json.loads(proofs, object_pairs_hook=unique)
    need(type(paths) is list and len(paths) == 24, "proof count")
    for path in paths:
        need(type(path) is dict and set(path) == {"header", "descendants", "index", "transaction",
             "current", "previous"} and type(path["index"]) is int and 0 <= path["index"] < 65536,
             "proof fields")
    result = subprocess.run(
        ["node", "--import", "./contracts/bcp02/test/offline.mjs", "experiments/bcp02-net-001-l/audit.mjs"],
        cwd=ROOT, timeout=90, input=encode(dict(request=request, proofs=paths)),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    need(result.returncode == 0, "inclusion audit failed")
    return json.loads(result.stdout, object_pairs_hook=unique)
