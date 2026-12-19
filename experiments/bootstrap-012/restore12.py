"""Paired recovery intervention. Retain the affected records and all digests."""
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify12 import LIMIT, NO_ROUTE, chain, digest, encode, regular, require, verify, verify_path
from repeat12 import compare, summary
from run12 import run


KEEP = {"chain-2.json", "2-3-gap.json", "2-4-gap.json"}


def load(root, name, review):
    raw = regular(root/name, LIMIT)
    require(digest(raw) == review["sha256"][name], "capture digest")
    return json.loads(raw)


def differences(root, original, trial, *, only_saved=False):
    changed = []
    for path in trial["paths"]:
        src, relay, mode = path["source"], path["relay"], path["mode"]
        name = f"{src}-{relay}-{mode}.json"
        if only_saved and name not in KEEP:
            continue
        a, b = load(HERE/"evidence", name, original), load(root, name, trial)
        require(a["events"] == b["events"], "changed update history")
        for before, after in zip(a["samples"], b["samples"], strict=True):
            left, right = before.pop("decisions"), after.pop("decisions")
            require(before == after, "changed eligibility")
            if left != right:
                changed.append(dict(path=name, ms=before["ms"], before=left, after=right))
    return changed


def check_saved():
    """Only these two changed paths can be rechecked from the saved frames."""
    root = HERE/"restored"
    require(set(os.listdir(root)) == KEEP, "retained inventory")
    raw = regular(HERE/"restore.json", 65536)
    receipt = json.loads(raw)
    require(encode(receipt) == raw, "receipt encoding")
    trial = receipt["review"]
    heads, frames, times, selectors = chain(load(root, "chain-2.json", trial), 2, set())
    require(times[7] == 19000 and times[8] == 20000 and selectors[6] == 0
            and selectors[7] == 2, "wrong target")
    require(trial["refresh_on_recovery"] is True, "wrong variant")
    for r in (3, 4):
        doc = load(root, f"2-{r}-gap.json", trial)
        path = verify_path(doc, 2, r, "gap", heads, frames, times, selectors, 7, recovery=True)
        require(path in trial["paths"], "restored path")
    original = verify(HERE/"evidence")
    require(differences(root, original, trial, only_saved=True) == receipt["changes"],
            "restored differences")
    return receipt


def collect(directory, program):
    directory.mkdir(mode=0o700)
    original = verify(HERE/"evidence")
    require(encode(original) == regular(HERE/"review.json", 65536), "retained reference")
    reports = []
    known = {d["profile"] for d in original["deployments"]}
    expected = [dict(path=f"2-{r}-gap.json", ms=ms, before=[NO_ROUTE]*2,
                     after=["SENT", "POLICY_DENIED"]) for r in (3, 4) for ms in (20004, 20005)]
    comparison = compare(program, HERE/"evidence", original)
    for i in ("first", "second"):
        root = directory/i
        run(root, original["deployments"], recovery=True)
        trial = verify(root, recovery=True)
        reports.append(trial)
        require(compare(program, root, trial) == comparison, "reader coverage")
        changes = differences(root, original, trial)
        require(changes == expected, "different effect: "+str(changes))
        for a, b in zip(original["deployments"], trial["deployments"], strict=True):
            require(b["profile"] not in known, "repeated deployment")
            known.add(b["profile"])
            require(a["issued_ms"] == b["issued_ms"] and a["withdrawal"] == b["withdrawal"],
                    "different decisions")
    require(summary(reports[0]) == summary(reports[1]), "changed outcome")
    return dict(review=reports[0], changes=expected, retained=sorted(KEEP),
                comparisons_per_run=comparison, repeated_review_sha256=digest(encode(reports[1])))


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        check_saved()
    elif len(sys.argv) == 3:
        sys.stdout.buffer.write(encode(collect(Path(sys.argv[1]), Path(sys.argv[2]))))
    else:
        sys.exit("usage: restore12.py --check | NEW_ABSOLUTE_DIRECTORY ABSOLUTE_OWN_READER")
