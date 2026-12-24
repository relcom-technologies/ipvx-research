"""Portable IPvX experiment inputs and answer comparator. Python standard library only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "docs/proposals/bcp-0.2"
NAME = ROOT / "experiments/name-001"


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def load(path):
    if path.stat().st_size > 1_000_000:
        raise ValueError("oversized document")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii") + b"\n"


def materials(load_json=load):
    frozen = load_json(SPEC / "vectors.json")["vectors"]
    local = load_json(ROOT / "bcp/evidence/offline-checks.json")
    actual = {v["id"]: v for v in local["cases"]}
    if len(frozen) != 50 or set(actual) != {v["id"] for v in frozen}:
        raise ValueError("inconsistent BCP evidence")
    cases, expected = [], []
    def add(task, answer):
        identifier = len(cases)+1
        cases.append(dict(task, id=identifier))
        expected.append(dict(answer, id=identifier))

    for v in frozen:
        row = actual[v["id"]]
        task = dict(kind="BCP", assumptions=v["assumptions"], receiver_nft=v["receiver_nft"] or 3,
                    ethernet=v["ethernet_hex"])
        add(task, dict(code=row["actual"], action=row["action"]))
        if v["id"] == "N29-REQUEST-HASH":
            corrected = local["fixture_errata"]
            replacement = bytes.fromhex(corrected["corrected_bcp_hex"])
            if sha256(replacement).hexdigest() != corrected["corrected_sha256"]:
                raise ValueError("broken correction")
            add(dict(task, ethernet=v["ethernet_hex"][:28]+replacement.hex()),
                dict(code=corrected["corrected_actual"], action="LOCAL_REJECT_NO_APPLICATION_EXECUTION"))
    for v in load_json(NAME / "vectors.json"):
        add(dict(kind="NAME", **{k: item for k, item in v.items() if k not in ("label", "code", "record")}),
            dict(code=v["code"], record=v["record"]))
    request = dict(schema=1, public_test_material_only=True, bcp_context=load_json(SPEC / "fixture-context.json"),
                   pending_hello=next(v["bcp_hex"] for v in frozen if v["id"] == "V01-HELLO"),
                   pending_challenge=next(v["bcp_hex"] for v in frozen if v["id"] == "V02-CHALLENGE"),
                   cases=cases)
    return request, expected


def compare(request, expected, report):
    if type(report) is not dict or set(report) != {"request_sha256", "answers"}:
        raise ValueError("wrong report fields")
    if report["request_sha256"] != sha256(encode(request)).hexdigest():
        raise ValueError("wrong input revision")
    rows = report["answers"]
    if type(rows) is not list or len(rows) != len(expected):
        raise ValueError("wrong number of answers")
    failed = []
    for row, oracle in zip(rows, expected):
        if type(row) is not dict or type(row.get("id")) is not int or row["id"] != oracle["id"]:
            raise ValueError("wrong or duplicate case ID")
        if encode(row) != encode(oracle):
            failed.append(oracle["id"])
    return dict(total=len(rows), matched=len(rows)-len(failed), failed=failed,
                independent_implementation_established=False, release_approved=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["export", "check"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    request, expected = materials()
    if args.command == "export":
        with args.path.open("xb") as out:
            out.write(encode(request))
        print(sha256(encode(request)).hexdigest())
        return 0
    result = compare(request, expected, load(args.path))
    print(json.dumps(result, indent=2))
    return int(bool(result["failed"]))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RecursionError) as error:
        sys.exit("invalid input: " + type(error).__name__)
