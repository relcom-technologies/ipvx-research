"""Cross-check ten saved public records with the existing readers and new tool."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rehearse import MASKS, digest, flip, invoke, require, selected
from audit7 import audit, files
from exercise7 import generate


def exercise(tool):
    inputs, expected, _ = generate()
    rows = json.loads(inputs["requests.json"])["cases"]
    for row, want in zip(rows, json.loads(expected)["answers"], strict=True):
        blob = bytes.fromhex(row["local"]+row["enroll"]+row["votes"])
        output = invoke(tool, ("assemble", row["source"]), blob, reject=want["code"] == "REJECT")
        if output:
            require(digest(output) == want["capture"], "exercise capture")
            pins = bytes.fromhex(row["local"])
            ids = json.loads(invoke(tool, ("check", row["source"], digest(pins)), pins+output))
            require(all(ids[k] == want[k] for k in ("initial", "final")), "exercise identities")
        else:
            require(want["code"] == "REJECT", "missing capture")


def review(tool, original_go, root):
    require(all(path.is_absolute() for path in (tool, original_go, root)), "absolute paths")
    require(not root.is_symlink() and {p.name for p in root.iterdir()} ==
            {f"{s}-{m}" for s in (1, 2) for m in MASKS}, "series inventory")
    records, used = [], set()
    for s in (1, 2):
        all_votes = files(root/f"{s}-15")
        roster = all_votes["roster.bin"]
        keys = {roster[i:i+32] for i in range(0, 384, 32)}
        require(len(keys) == 12 and not keys & used, "independent keys per run")
        used.update(keys)
        votes = all_votes["votes.bin"]
        index = {votes[j]: votes[j:j+129] for j in range(0, len(votes), 129)}
        other = root/f"{3-s}-7"/"local.bin"
        foreign = files(other.parent)["local.bin"]
        first = None
        for mask in MASKS:
            path = root/f"{s}-{mask}"
            report = audit(path)
            data = files(path)
            require(report["source"] == s and report["mask"] == mask, "case")
            require(all(data[n] == all_votes[n] for n in
                        ("local.bin", "source.txt", "roster.bin", "enroll.bin")), "changed inputs")
            order = selected(mask)
            require(data["votes.bin"] == b"".join(index[n] for n in reversed(order)), "votes")
            pins, pcap = data["local.bin"], data["boot.pcap"]
            ids = {k: report[k] for k in ("profile", "initial", "final")}
            require(len(set(ids.values())) == 3 and (first is None or ids == first), "identities")
            first = ids
            raw = pins+data["enroll.bin"]
            require(invoke(tool, ("assemble", s), raw+b"".join(index[n] for n in order)) == pcap,
                    "reassembly from ascending votes")
            require(json.loads(invoke(tool, ("check", s, digest(pins)), pins+pcap)) == ids, "inspection")
            invoke(tool, ("check", s, digest(foreign)), foreign+pcap, reject=True)
            invoke(tool, ("check", s, digest(pins)), pins+flip(pcap), reject=True)
            invoke(tool, ("assemble", s), raw+flip(data["votes.bin"]), reject=True)
            common = [path/"boot.pcap", str(s), "2000000004", "--trusted-test-clock"]
            for reader in ([original_go], [sys.executable, "-I", "-B", HERE.parent/"bootstrap-003"/"provision.py"]):
                for match, local in ((True, path/"local.bin"), (False, other)):
                    p = subprocess.run([*reader, local, *common], input=b"", capture_output=True, timeout=15)
                    if match:
                        require(p.returncode == 0 and not p.stderr and json.loads(p.stdout) == ids,
                                "legacy reader disagreement")
                    else:
                        require(p.returncode == 1 and not p.stdout and p.stderr == b"REJECT\n",
                                "legacy cross-use")
            records.append(dict(report, sha256={k: digest(v) for k,v in sorted(data.items())}))
    require(records[0]["profile"] != records[-1]["profile"], "deployment collision")
    return dict(records=records, keys=len(used), frames=sum(r["frames"] for r in records),
                octets=sum(r["octets"] for r in records), independent_operators_established=False)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: verify7.py ABSOLUTE_BINARY ORIGINAL_GO_READER PUBLIC_DIRECTORY")
    result = review(*map(Path, sys.argv[1:]))
    exercise(Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True, indent=2))
