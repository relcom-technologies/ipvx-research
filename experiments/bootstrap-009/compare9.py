"""Run only the two local builds and old readers. Never run a submitted program."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cases9 import check, corpus, digest, encode, exercise, frames, local_read, rebuild
from check9 import compare


def run(cmd, data, reject=False):
    result = subprocess.run(cmd, input=data, capture_output=True, timeout=15)
    if reject:
        check((result.returncode, result.stdout, result.stderr) == (1, b"", b"REJECT\n"),
              "refusal contract")
    else:
        check(result.returncode == 0 and result.stdout and not result.stderr, "execution contract")
    return result.stdout


def inspect(founding, legacy, root, source, local, capture):
    records = frames(capture)
    def identity(i):
        return digest(b"IPvX/BOOTSTRAP-001\0"+records[i][22:190])

    ids = dict(profile=digest(b"IPvX/BOOTSTRAP-003/profile\0"+local[4:184]),
               initial=identity(8), final=identity(12))
    args = [founding, "check-split", str(source), digest(local)]
    check(json.loads(run(args, local+capture)) == ids, "split inspection")
    first = root/"local.bin"
    second = root/"boot.pcap"
    first.write_bytes(local)
    second.write_bytes(capture)
    for reader in ([legacy], [sys.executable, "-I", "-B", HERE.parent/"bootstrap-003"/"provision.py"]):
        output = run([*reader, first, second, str(source), "2000000004", "--trusted-test-clock"], b"")
        check(json.loads(output) == ids, "old reader")
    run([*args[:-1], "0"*64], local+capture, reject=True)
    for i, j in ((9, 191), (13, 191), (14, -1)):
        altered = list(records)
        raw = bytearray(records[i])
        raw[j] ^= 1
        altered[i] = bytes(raw)
        run(args, local+rebuild(capture, altered), reject=True)
    return ids


def matrix(founding, legacy, c_program):
    check(all(p.is_file() and p.is_absolute() for p in (founding, legacy, c_program)), "paths")
    cases = corpus(local_read)
    files, expected = exercise(cases)
    check(expected == (HERE/"expected.json").read_bytes(), "reference changed")
    answers = {"c": [], "go": []}
    sizes, masks, heads = set(), set(), set()
    counts = dict(accepted=0, refused=0, inspected=0, inspection_rejections=0, earlier_reads=0)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for i, (src, data, label, reference) in enumerate(cases, 1):
            try:
                for name, cmd in (("c", [c_program]), ("go", [founding, "assemble-split"])):
                    actual = run([*cmd, str(src)], data, reject=reference is None)
                    check(actual == (reference or b""), name+" capture")
                    answers[name].append(dict(id=i, code="ACCEPT" if actual else "REJECT",
                                              capture=digest(actual) if actual else ""))
                if reference is None:
                    counts["refused"] += 1
                    continue
                ids = inspect(founding, legacy, root, src, data[:312], reference)
                counts["accepted"] += 1
                counts["inspected"] += 1
                counts["inspection_rejections"] += 4
                counts["earlier_reads"] += 2
                sizes.add(len(reference))
                records = frames(reference)
                masks.add((records[8][190], records[12][190]))
                heads.add(tuple(ids.values()))
            except (ValueError, subprocess.SubprocessError) as err:
                raise ValueError(f"case {i} ({label}), source {src}: {err}") from err
    check((len(masks), len(heads)) == (25, 4), "coverage")
    scores = {}
    for name, rows in answers.items():
        submission = encode(dict(cases_sha256=digest(files["cases.json"]), answers=rows))
        scores[name] = compare(expected, submission)
        check(scores[name]["matched"] == len(cases), "submission mismatch")
    return dict(**counts, mask_pairs=len(masks), lengths=sorted(sizes), distinct_histories=len(heads),
                scores=scores, cases_sha256=digest(files["cases.json"]),
                independent_implementation_established=False, physical_links=False)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: compare9.py ABS_FOUNDING ABS_LEGACY ABS_C_PROGRAM")
    sys.stdout.buffer.write(encode(matrix(*map(Path, sys.argv[1:]))))
