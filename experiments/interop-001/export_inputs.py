"""Export five primary and four supplemental INTEROP exercises and notes from HEAD."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile, ZipInfo, ZIP_STORED

# Isolated invocation (-I) does not implicitly load the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from kit import ROOT, encode, materials, unique

DIGEST = "7351416cbe3f51c0f36666bce226d1966cad84b8807c7918658d0c7744d3d997"
BOOT_DIGEST = "ab5d844588ace94b31902d4d550946d81510842d92e71ba5de25e27ebc7ad29c"
BOOT = "experiments/interop-002/cases.json"
LINK = "experiments/interop-003/cases.json"
LINK_DIGEST = "e2a1b0d1e7f9e510f37dd9907d121def9a96201137634cac571c3ddb3a0f70d9"
PORT = "experiments/interop-004/cases.json"
PORT_DIGEST = "2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df"
RECOVERY = "experiments/interop-005/cases.json"
RECOVERY_DIGEST = "68cea2a357de6a943b041836b50476c0c3274a41e5fe1e09ccbc263eec9da0d2"
EXTRA = "experiments/interop-006/cases.json"
EXTRA_DIGEST = "91c26b044d7c6f746105947fa96cd418b9064765e242cba2b79b4f85e657d91e"
TRANSIT = "experiments/interop-007/cases.json"
TRANSIT_DIGEST = "97ad82c1b33758328903dc1ab7d0c99a1f5287d8226f571157c4803aa3cb3d02"
CLIENT = "experiments/interop-008/cases.json"
CLIENT_DIGEST = "7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1"
SENDER = "experiments/interop-009/cases.json"
SENDER_DIGEST = "04b230e0c8fec34cca57d2ac6cfdf109f06758570b6ec72760b9a5c9947931fe"
NOTES = (
    "experiments/stream-006/opening.md",
    "experiments/stream-006/example.json",
    "experiments/stream-007/replay.md",
    "experiments/stream-007/evidence/inputs.json",
    *(f"experiments/stream-007/evidence/{who}-{case}/control.pcap"
      for case in ("40961-prefix7", "40961-final", "1000000000-prefix7") for who in ("a", "b")),
    "experiments/stream-008/final-ack.md",
    "experiments/stream-012/replay.md",
    "experiments/stream-012/evidence/inputs.json",
    *(f"experiments/stream-012/evidence/{sender}-{case}.pcap"
      for sender in ("python", "go") for case in ("prefix7", "final", "delayed")),
    "experiments/stream-013/plan.md",
    "experiments/stream-013/cases.json",
    "experiments/interop-009/sender.md",
    "experiments/interop-008/client.md",
    "experiments/interop-008/ports/replay.md",
    "experiments/interop-008/ports/ethernet.md",
    "experiments/interop-008/ports/outage.md",
    "experiments/interop-008/ports/clock.md",
    *(f"experiments/interop-008/ports/{series}/{name}"
      for series in ("ethernet", "outage", "clock")
      for name in ("attempts.jsonl", "links.json", "results.json")),
    "experiments/interop-008/ports/evidence/results.json",
    *(f"experiments/interop-008/ports/{series}/{sender}-{fault}.pcap"
      for series in ("evidence", "ethernet", "outage", "clock")
      for sender in ("python", "go") for fault in ("prefix7", "final")),
    "experiments/interop-007/relay.md",
    "experiments/stream-005/README.md",
    *(f"experiments/stream-005/evidence/inputs-{who}-{lane}.json"
      for who in ("a", "b") for lane in (0, 1)),
    *(f"experiments/stream-005/evidence/{who}-{lane}-{hold}-{mode}-{loss}/control.pcap"
      for who in ("a", "b") for lane in (0, 1) for hold in ("data", "ack")
      for mode in ("keep", "data", "ack") for loss in ("one", "both")),
    "experiments/stream-004/README.md",
    *(f"experiments/stream-004/evidence/inputs-{who}.json" for who in ("a", "b")),
    *(f"experiments/stream-004/evidence/{who}-{lane}-{hold}-{mode}/control.pcap"
      for who in ("a", "b") for lane in (0, 1)
      for hold in ("data", "ack") for mode in ("keep", "data", "ack")),
    "experiments/stream-003/README.md",
    "experiments/stream-003/evidence/inputs.json",
    *(f"experiments/stream-003/evidence/{who}-40961-{mode}/control.pcap"
      for who in ("a", "b") for mode in ("prefix1", "prefix4", "prefix7", "ack", "final")),
    "experiments/stream-003/evidence/a-1000000000-prefix7/control.pcap",
    "experiments/stream-003/evidence/b-1000000000-final/control.pcap",
    "experiments/stream-002/README.md",
    "experiments/stream-002/evidence/inputs.json",
    *("experiments/stream-002/evidence/"+case+"/control.pcap"
      for case in ("a-40961", "b-40961", "a-1000000000", "b-1000000000")),
    "experiments/route-005/README.md",
    *(f"experiments/route-005/evidence/{mode}/{name}"
      for mode in ("full", "primary", "both")
      for name in ("bootstrap.json", "frames.pcap", "inputs.json")),
    "experiments/route-004/README.md",
    "experiments/route-004/evidence/inputs.json",
    *("experiments/route-004/evidence/"+case+"/transfer.pcap"
      for case in ("a-data", "b-data", "a-receipt", "b-receipt")),
    "experiments/route-003/README.md",
    "experiments/route-003/evidence/inputs.json",
    "experiments/route-003/evidence/a/transfer.pcap",
    "experiments/route-003/evidence/b/transfer.pcap",
    "experiments/interop-006/README.md",
    "experiments/interop-005/README.md",
    "experiments/stack-012/README.md",
    "experiments/stack-013/README.md",
    "experiments/content-001/README.md",
    "experiments/content-002/README.md",
    "experiments/content-002/port.md",
    "experiments/content-003/README.md",
    "experiments/content-003/provision.json",
    "experiments/bootstrap-006/README.md",
    "experiments/interop-004/README.md",
    "experiments/bootstrap-005/README.md",
    "docs/ipvx-roadmap.md",
    "docs/proposals/bcp-minimal-0.1.md",
    "docs/proposals/bcp-0.2-implementation-notes.md",
    *("docs/proposals/bcp-0.2/"+name for name in (
        "README.md", "profile.json", "contract-views.json", "wire-format.json",
        "fixture-context.json", "rfc9180-reference.json", "sources.json")),
    *("experiments/"+name+"/README.md" for name in (
        "interop-001", "interop-002", "name-001", "bootstrap-001", "bootstrap-002",
        "route-001", "route-002", "compact-001", "stream-001", "stack-003", "stack-004",
        "stack-006", "stack-007", "stack-008", "stack-009", "compact-002", "interop-003", "compact-003", "compact-004")),
    "experiments/compact-003/examples.json",
    "experiments/stack-009/timer-cases.json",
    "experiments/bootstrap-003/README.md",
    "experiments/bootstrap-003/examples.json",
    "experiments/bootstrap-004/README.md",
    "experiments/bootstrap-004/examples.json",
    "experiments/stack-010/README.md",
    *("experiments/stack-010/"+case+"/"+name
      for case in ("split", "evidence/a-r-carrier-8193", "evidence/b-s-silent-8193")
      for name in ("local.bin", "boot.pcap", "transfer.pcap")),
    "experiments/stack-010/split/relays.bin",
    "experiments/stack-011/README.md",
    *("experiments/stack-011/evidence/"+case+"/"+name
      for case in ("a-r-carrier-8193", "b-s-silent-8193")
      for name in ("local.bin", "policy.bin", "boot.pcap", "transfer.pcap")),
)
TEMPLATES = ("START.md", "start-ru.md", "evidence.md")


def blank(raw, digest, count):
    if sha256(raw).hexdigest() != digest:
        raise ValueError("input revision changed")
    cases = json.loads(raw, object_pairs_hook=unique)["cases"]
    if len(cases) != count:
        raise ValueError("case count")
    rows = []
    for i, case in enumerate(cases, 1):
        if type(case["id"]) is not int or case["id"] != i:
            raise ValueError("case order")
        if digest == TRANSIT_DIGEST:
            rows.append(dict(id=i, created=None, results=[None]*len(case["ops"])))
            continue
        if digest == CLIENT_DIGEST:
            steps = [dict(code="", p=None, f=None, ack=None, digest=None) for _ in case["records"]]
            rows.append(dict(id=i, steps=steps))
            continue
        if digest == SENDER_DIGEST:
            steps = [dict(code="", lane=None, confirmed=None, offsets=[]) for _ in case["events"]]
            rows.append(dict(id=i, steps=steps))
            continue
        if digest == RECOVERY_DIGEST:
            sessions = [[dict(exit=0) if step["stop"] else
                         dict(code="", head="", seq=0, tail="", decision="")
                         for step in group] for group in case["sessions"]]
            rows.append(dict(id=i, sessions=sessions))
            continue
        if digest in (PORT_DIGEST, EXTRA_DIGEST):
            steps = [dict(code="", head="") for _ in case["events"]]
            rows.append(dict(id=i, steps=steps))
            continue
        if count == 96:
            fields = ("frame_sha256",)
        elif count == 48:
            fields = ("initial", "final")
        elif case["kind"] == "BCP":
            fields = ("action",)
        elif case["kind"] == "NAME":
            fields = ("record",)
        else:
            raise ValueError("case kind")
        rows.append(dict(id=i, code="", **dict.fromkeys(fields, "")))
    if digest == TRANSIT_DIGEST:
        answer = dict(schema="INTEROP-007/answers/1", cases_sha256=digest, answers=rows)
    elif digest in (CLIENT_DIGEST, SENDER_DIGEST):
        answer = dict(cases_sha256=digest, answers=rows)
    else:
        answer = dict(request_sha256=digest, answers=rows)
    return (json.dumps(answer, indent=2)+"\n").encode()


def package(revision, read, request):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("invalid revision")
    # Explicit file list. Never walk the working directory or include an
    # implementation, comparator, captured answers or untracked file.
    files = {path: read(path) for path in NOTES}
    for path in TEMPLATES:
        raw = read("experiments/interop-001/pack/"+path+".in")
        files[path] = raw.replace(b"{{REVISION}}", revision.encode())
    files["request.json"] = request
    files[BOOT] = read(BOOT)
    files["answer-template.json"] = blank(request, DIGEST, 91)
    files["boot-answer-template.json"] = blank(files[BOOT], BOOT_DIGEST, 48)
    files[LINK] = read(LINK)
    files["link-answer-template.json"] = blank(files[LINK], LINK_DIGEST, 96)
    files[PORT] = read(PORT)
    files["port-answer-template.json"] = blank(files[PORT], PORT_DIGEST, 40)
    files[RECOVERY] = read(RECOVERY)
    files["recovery-answer-template.json"] = blank(files[RECOVERY], RECOVERY_DIGEST, 24)
    files[EXTRA] = read(EXTRA)
    files["extra-answer-template.json"] = blank(files[EXTRA], EXTRA_DIGEST, 96)
    files[TRANSIT] = read(TRANSIT)
    files["transit-answer-template.json"] = blank(files[TRANSIT], TRANSIT_DIGEST, 198)
    files[CLIENT] = read(CLIENT)
    files["client-answer-template.json"] = blank(files[CLIENT], CLIENT_DIGEST, 32)
    files[SENDER] = read(SENDER)
    files["sender-answer-template.json"] = blank(files[SENDER], SENDER_DIGEST, 50)
    return archive(files)


def archive(files):
    files = files.copy()
    files["SHA256SUMS.txt"] = "".join(
        f"{sha256(raw).hexdigest()}  {path}\n" for path, raw in sorted(files.items())
    ).encode()
    # Fixed timestamps, attributes, entry order and stored bytes. Rebuilding
    # this distribution does not depend on zlib versions or host timezone.
    result = BytesIO()
    with ZipFile(result, "w") as archive:
        for path, raw in sorted(files.items()):
            info = ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, raw, compress_type=ZIP_STORED)
    return result.getvalue()


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=ROOT)


def snapshot(*extra_programs):
    sha = git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()

    def committed(path):
        return git("cat-file", "blob", sha+":"+path)

    # Refuse local modifications to the programs producing the archive.
    for name in ("export_inputs.py", "kit.py", *extra_programs):
        path = "experiments/interop-001/"+name
        if committed(path) != (ROOT/path).read_bytes():
            raise ValueError("use the exporter and kit from the selected commit")
    return sha, committed


def request_bytes(read):
    def load_json(path):
        data = read(path.relative_to(ROOT).as_posix())
        if len(data) > 1_000_000:
            raise ValueError("oversized document")
        return json.loads(data, object_pairs_hook=unique)

    return encode(materials(load_json)[0])


def build():
    sha, committed = snapshot()
    return package(sha, committed, request_bytes(committed))


def write_new(path, data):
    with path.open("xb") as f:
        f.write(data)
    print(sha256(data).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export_inputs.py NEW_OUTPUT.zip")
    try:
        write_new(Path(sys.argv[1]), build())
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit("input export failed: "+str(err))
