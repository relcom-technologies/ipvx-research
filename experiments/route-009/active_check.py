"""Compare locally produced active run summaries, after both full reviewers."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads(path.read_bytes())


def require(valid, message):
    if not valid:
        raise ValueError(message)


def verify(module, clocks, normal, delays):
    clock = read(clocks)
    require(clock["counts"] == dict(installed=16, superseded=16, authentication=16, terminal=0)
            and clock["holds"] == 48, "active clock totals")
    first = read(HERE/"active-clock-first.json")
    require(len(first["rows"]) == len(clock["rows"]) == 48, "clock coverage")
    for before, after in zip(first["rows"], clock["rows"], strict=True):
        expected = "installed" if before["age"] <= 5000000 else (
            "authentication" if before["changed"] else "superseded")
        require(after == dict(before, result=expected), "clock input or result changed")

    a, b = read(normal/"measured.json"), read(delays/"measured.json")
    image = module.read_bytes()
    require(a["module_sha256"] == b["module_sha256"] == sha256(image).hexdigest()
            and a["module_bytes"] == len(image), "inconsistent active image")
    old = read(HERE/"active-results.json")
    late = read(HERE/"active-delay-results.json")
    require(a["public_keys"] == old["public_keys"] == 1260 and b["observed"] == late["observed"],
            "coverage changed")
    require(a["trials"].keys() == old["trials"].keys() and b["evidence"].keys() == late["evidence"].keys(),
            "trial inventory")
    for label, row in a["trials"].items():
        require(row == dict(old["trials"][label], evidence=row["evidence"]), "port result " + label)

    seen, digests = set(), set()
    for folder, entries in ((normal, a["trials"]), (delays, b["evidence"])):
        for label, value in entries.items():
            placement, case = label.split("/")
            filename = ("pair-" if folder == normal else "") + case + ".json"
            raw = (folder/f"wasm-{placement}"/filename).read_bytes()
            digest = sha256(raw).hexdigest()
            require(digest == (value["evidence"] if folder == normal else value)
                    and digest not in digests, "recording " + label)
            digests.add(digest)
            roster = {key for pair in json.loads(raw)["roster"] for key in pair}
            require(len(roster) == 84 and seen.isdisjoint(roster), "repeated public key")
            seen.update(roster)
    require(len(seen) == 5796 and len(digests) == 69, "incomplete active series")
    return dict(module_sha256=a["module_sha256"], module_bytes=len(image), clock=clock["counts"],
                holds=clock["holds"], public_keys=len(seen), normal_trials=len(a["trials"]),
                delays=b["observed"], omissions={k: v["evidence"] for k, v in a["trials"].items()},
                delayed_replies=b["evidence"])


if __name__ == "__main__":
    require(len(sys.argv) == 5, "usage: active_check.py MODULE CLOCK_JSON NORMAL DELAYS")
    result = verify(*map(Path, sys.argv[1:]))
    print(json.dumps(result, indent=2))
