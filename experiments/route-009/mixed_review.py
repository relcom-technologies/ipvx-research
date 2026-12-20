"""Offline review of a transit implementation on private ROUTE-009 Ethernet."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit9 import CASES, Router, audit, best, capture, identity, parameters, unpack
from mixed_observations import observe
from capture_reader import bounded, document
from profile8 import canonical, check

DOMAIN = b"IPvX/ROUTE-009/go-receipt\0"
ASSIGNMENTS = (7, 13)
MATCH = ("case", "advertisements", "confirms", "crossings", "direct_returns", "exchanges",
         "exports", "final_hops", "held", "losses", "ordinary_returns", "outage_drops",
         "recovery_retries", "refusals", "sessions", "stale_probes", "stale_rejections")


def envelope(raw, count):
    """Accept only the fixed flat tar. No path supplied by a recording is written."""
    check(0 < len(raw) <= 3 << 20 and count in (1, 2), "capture envelope size")
    names = {"ethernet.tar": 2 << 20, **{f"go-{i}.json": 4096 for i in range(count)}}
    files = {}
    with tarfile.open(fileobj=BytesIO(raw), mode="r:") as source:
        for item in source:
            check(item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and item.sparse is None
                  and item.offset_data == item.offset+512 and item.name in names and
                  0 < item.size <= names.pop(item.name), "unexpected envelope member")
            check(item.offset_data+item.size <= len(raw), "truncated envelope member")
            files[item.name] = source.extractfile(item).read()
            check(len(files[item.name]) == item.size, "truncated member")
        check(not names and len(raw)-source.offset >= 1024 and not any(raw[source.offset:]),
              "missing member or trailing data")
    return files


def segments(events):
    result = []
    start = None
    for i, event in enumerate(events):
        if event[1] == "boot":
            check(start is None, "overlapping generations")
            start = i
        if event[1] in ("halt", "finish"):
            check(start is not None, "unexpected generation end")
            result.append(sha256(canonical(events[start:i+1])).hexdigest())
            start = None
    check(start is None, "unterminated generation")
    return result


def signed(raw, key, expected):
    record = document(raw)
    check(canonical(record)+b"\n" == raw, "noncanonical receipt")
    sig = record.pop("signature")
    check(type(sig) is str and re.fullmatch("[0-9a-f]{128}", sig), "receipt signature encoding")
    payload = canonical(record)
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(sig), DOMAIN+payload)
    except InvalidSignature:
        raise ValueError("invalid generation signature") from None
    check(payload == canonical(expected), "generation receipt mismatch")


def receipts(files, rows, wires, state, case, node, executable):
    observed = observe(rows, wires, case, node)
    row = rows[node]
    events = segments(row["events"])
    digests = []
    for g, (digest, changes) in enumerate(zip(events, observed["generations"], strict=True)):
        value = dict(node=node, checkpoint=row["checkpoint"], generation=g,
                     executable_sha256=executable, events_sha256=digest, counters=changes)
        raw = files[f"go-{g}.json"]
        signed(raw, state.key(node), value)
        digests.append(sha256(raw).hexdigest())
    check(len(files) == len(digests)+1, "unexpected receipt count")
    return dict(observed, receipt_sha256=digests)


def compare(control, result):
    for k in MATCH:
        check(control[k] == result[k], "control mismatch "+k)
    for k in ("installs", "links", "loss", "received", "superseded"):
        check(control["handshake_replay"][k] == result["handshake_replay"][k],
              "handshake mismatch "+k)


def one(path, case, node, executable, used, control):
    mode = parameters(case)[0]
    check(node in ASSIGNMENTS and type(executable) is str and
          re.fullmatch("[0-9a-f]{64}", executable), "assignment or binary digest")
    raw = bounded(path, 3 << 20)
    files = envelope(raw, 1+int(node in CASES[case]))
    with tempfile.TemporaryDirectory() as work:
        source, folder = Path(work)/"ethernet.tar", Path(work)/"view"
        source.write_bytes(files["ethernet.tar"])
        unpack(source, folder)
        result = audit(folder, case, used)
        compare(control, result)
        # Re-open only our private copy. Keep the original data-only audit unchanged.
        hashes = {}
        scope = dict(schema="ROUTE-009", failures=CASES)
        state, rows = identity(folder, case, hashes, set(), domain=Router.domain, **scope)
        _, wires, *_ = capture(folder, hashes, rows, case, state,
                               select=lambda _, n, j: best(mode, n, j), **scope)
        router = receipts(files, rows, wires, state, case, node, executable)
    return dict(placement=node, archive_sha256=sha256(raw).hexdigest(),
                ethernet_sha256=sha256(files["ethernet.tar"]).hexdigest(),
                router=router, **result)


def controls():
    """Exclude every public key already present in the all-Python controls."""
    data = document(bounded(HERE/"ethernet-results.json", 65536))
    used, expected = set(), {}
    for case, control in zip(CASES, data["trials"], strict=True):
        raw = bounded(HERE/"ethernet"/(case+".tar"), 2 << 20)
        check(case == control["case"] and sha256(raw).hexdigest() == control["archive_sha256"],
              "unexpected control")
        with tarfile.open(fileobj=BytesIO(raw), mode="r:") as archive:
            roster = document(archive.extractfile("bootstrap.json").read())["roster"]
        used.update(k for pair in roster for k in pair)
        expected[case] = control
    check(len(used) == data["public_keys"] == 1008, "control registrations")
    return used, expected


def series(source, executable):
    check(not source.is_symlink() and source.is_dir() and
          {p.name for p in source.iterdir()} == {"go7", "go13"}, "assignment set")
    used, expected = controls()
    results = []
    for n in ASSIGNMENTS:
        folder = source/f"go{n}"
        check(folder.is_dir() and not folder.is_symlink() and
              {p.name for p in folder.iterdir()} == {k+".tar" for k in CASES}, "trial set")
        runs = [one(folder/(k+".tar"), k, n, executable, used, expected[k]) for k in CASES]
        check(sum(r["exchanges"] for r in runs) == 72 and sum(r["refusals"] for r in runs) == 24
              and sum(r["final_hops"] for r in runs) == 48
              and sum(len(r["reconnect_us"]) for r in runs) == 16, "trial totals")
        check(sum(r["router"]["superseded"] for r in runs) == 6 and
              sum(r["router"]["restarts"] for r in runs) == 8 and
              sum(len(r["router"]["generations"]) for r in runs) == 20,
              "placement coverage")
        results.extend(runs)
    check(len(used) == 3024, "public key coverage")
    return dict(schema="ROUTE-009/mixed-ethernet/1", executable_sha256=executable,
                public_keys=len(used)-1008, trials=results)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: mixed_review.py DIRECTORY EXECUTABLE_SHA256")
    print(json.dumps(series(Path(sys.argv[1]), sys.argv[2]), sort_keys=True, indent=2))
