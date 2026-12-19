"""Generate a control-only exercise and a separate reviewer archive after full replay."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import sys
from zipfile import ZipFile, ZipInfo

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit6 import audit
from profile6 import PEERS, canonical, check
from capture_reader import HEADER, bounded, document


def encoded(obj):
    return canonical(obj)+b"\n"


def manifest(files):
    return "".join(f"{sha256(b).hexdigest()}  {p}\n" for p, b in sorted(files.items())).encode()


def archive(files):
    contents = dict(files, **{"SHA256SUMS.txt": manifest(files)})
    output = BytesIO()
    with ZipFile(output, "w") as z:
        for name, raw in sorted(contents.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            z.writestr(entry, raw)
    return output.getvalue()


def extract(folder, case, result, task, expected, empty, extra, index_extra=None):
    rows = {n: document(bounded(folder/f"node-{n}.json", 262144))["events"] for n in PEERS}
    windows, sent, arrivals = {}, {}, []
    for n, events in rows.items():
        periods = []
        for i, (t, op, *args) in enumerate(events):
            if op == "boot":
                periods.append([t])
            if op in ("halt", "finish"):
                periods[-1].append(t)
            if op == "tx":
                sent[args[1]] = t
            if op == "rx":
                arrivals.append((t, n, i, args[0], args[1]))
        windows[str(n)] = periods
    raw = bounded(folder/"frames.pcap", 2 << 20)
    output = bytearray(HEADER)
    offset = len(HEADER)
    frames, control = [], set()
    for rx, b, _, a, h in sorted(arrivals):
        _, _, size, _ = unpack_from("<IIII", raw, offset)
        end = offset+16+size
        wire = raw[offset+16:end]
        check(sha256(wire).hexdigest() == h, "unexpected frame order")
        if wire[20] in (1, 2, 3, 4):
            output.extend(raw[offset:end])
            frames.append([a, b, sent[h], rx])
            control.add(h)
        offset = end
    check(offset == len(raw), "incomplete capture")
    roster = document(bounded(folder/"bootstrap.json", 65536))["roster"]
    task[case+"/control.pcap"] = bytes(output)
    index = dict(roster=roster, windows=windows, frames=frames, capture_sha256=sha256(output).hexdigest())
    if index_extra is not None:
        fields = index_extra(rows, control)
        check(index.keys().isdisjoint(fields), "overlapping index keys")
        index.update(fields)
    task[case+"/index.json"] = encoded(index)
    summary = {k: result[k] for k in ("preboot_drops", "rate_rejections", "retries", "setup_us",
                                     "sessions", "outage_drops", "reconnect_us", *extra)}
    expected["links"].append(dict(case=case, **summary))
    empty["links"].append(dict(case=case, **dict.fromkeys(summary)))
    for n in (1, 2):
        for event in rows[n]:
            if event[1] == "choose" and event[3] == 5:
                t, _, _, _, path, cost, count = event
                key = dict(case=case, at_us=t, source=n)
                expected["decisions"].append(dict(key, path=path, cost=cost, count=count))
                empty["decisions"].append(dict(key, path=None, cost=None, count=None))


def generate(here, verify, cases, extra=(), *, index_extra=None):
    common = document(bounded(here.parent/"route-003/evidence/inputs.json", 2 << 20))
    fixed = {name: common[name] for name in ("interfaces", "edges", "connections", "profile", "utc")}
    fixed["nodes"] = [{k: row[k] for k in ("nft", "epoch", "roles", "status", "owner")}
                      for row in common["nodes"]]
    wire = here.parents[1]/"docs/proposals/bcp-0.2/wire-format.json"
    task = {"START.md": bounded(here/"exercise.md", 32768),
            "registry.json": encoded(fixed), "wire-format.json": bounded(wire, 262144)}
    expected, empty = (dict(links=[], decisions=[]) for _ in range(2))
    seen, sources = set(), []
    for case, mode in cases:
        folder = here/"evidence"/mode
        result = verify(folder, mode, seen)
        extract(folder, case, result, task, expected, empty, extra, index_extra)
        sources.append(dict(case=case, mode=mode,
                            report_sha256=sha256((folder/"report.json").read_bytes()).hexdigest()))
    exercise = sha256(manifest(task)).hexdigest()
    task["answer-template.json"] = encoded(dict(empty, exercise=exercise))
    review = {"observed.json": encoded(dict(expected, exercise=exercise)),
              "sources.json": encoded(dict(sources=sources)),
              "START.md": bounded(here/"review.md", 16384),
              "compare.py": bounded(here/"compare.py", 16384)}
    return archive(task), archive(review)


def build():
    return generate(HERE, audit, zip("ABCD", ("right", "split", "steady", "left"), strict=True))


def write(build):
    if len(sys.argv) != 2:
        sys.exit("usage: handoff.py NEW_OUTPUT_DIRECTORY")
    dest = Path(sys.argv[1])
    material = build()
    dest.mkdir(mode=0o700)
    for name, data in zip(("exercise.zip", "review.zip"), material, strict=True):
        with (dest/name).open("xb") as file:
            file.write(data)
        print(sha256(data).hexdigest(), name)


if __name__ == "__main__":
    write(build)
