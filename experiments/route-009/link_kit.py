"""Project the two transit devices from verified Ethernet histories, with no executable inputs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit9
import audit8
import mixed_review
from capture_reader import bounded, document
from device_kit import shared
from link_history import History
from profile8 import (FAIL, HALT, HERE8, MODES, PROFILE, REPORT_DOMAIN, best, check)
from bcp.wire import decode_ethernet

ROW = 201
ROOT = HERE.parents[1]


def recorded():
    """Always validate the complete archive sets before projecting any of their histories."""
    earlier = HERE8/"evidence"
    for mode in MODES:
        folder = earlier/mode
        audit8.audit(folder, mode)
        yield "loss", folder, mode, None
    original = document(bounded(HERE/"ethernet-results.json", 65536))
    check(audit9.series(HERE/"ethernet") == original, "Python index changed")
    mixed = document(bounded(HERE/"mixed-ethernet-results.json", 262144))
    check(mixed_review.series(HERE/"mixed-ethernet", mixed["executable_sha256"]) == mixed,
          "mixed index changed")
    for trial in original["trials"] + mixed["trials"]:
        case = trial["case"]
        node = trial.get("placement")
        group = "python" if not node else "go"+str(node)
        source = HERE/"ethernet" if not node else HERE/"mixed-ethernet"/group
        raw = bounded(source/(case+".tar"), 3 << 20)
        check(sha256(raw).hexdigest() == trial["archive_sha256"], "changed capture")
        if node:
            raw = mixed_review.envelope(raw, 1+int(node in audit9.CASES[case]))["ethernet.tar"]
        with tempfile.TemporaryDirectory() as work:
            inner, directory = Path(work)/"input.tar", Path(work)/"original"
            inner.write_bytes(raw)
            audit9.unpack(inner, directory)
            yield group, directory, case, trial


def join(folder, case, delayed, used):
    scope = dict(schema="ROUTE-009" if delayed else "ROUTE-008",
                 failures=audit9.CASES if delayed else FAIL)
    hashes = {}
    state, rows = audit9.identity(folder, case, hashes, used, **scope,
                                 domain=audit9.Router.domain if delayed else REPORT_DOMAIN)
    mode = case.split("-")[0]
    _, wires, *_ = audit9.capture(folder, hashes, rows, case, state,
                                 select=lambda _, n, j: best(mode, n, j), **scope)
    return rows, wires


def steps(events, wires):
    """Distinguish tap arrival from presentation to the session handler."""
    for i, (at, op, *args) in enumerate(events):
        if op == "boot":
            yield at, args[0], None, b"", None
        if op not in ("tx", "rx", "resume"):
            continue
        peer, key = args
        raw = wires[key]
        following = events[i+1]
        decision = following[1] if following[2:4] == args and following[1] in (
            "drop", "loss", "prefer", "reject", "hold", "defer", "superseded") else None
        if op == "rx" and decision in ("drop", "loss", "defer"):
            continue
        check((op == "resume") == (decision == "superseded"), "deferred input pairing")
        action = 3 if op == "tx" else 2
        if decision == "reject":
            if following[4] == "POLICY_DENIED":
                check(raw[20] == 1, "unexpected budget refusal")
                action = 4
            else:
                check(following[4] == "AUTH_FAILED" and raw[20] == 4, "unexpected refusal")
        yield at, action, peer, raw, decision


class Exercise:
    def __init__(self):
        self.payload = bytearray(PROFILE)
        self.answers = bytearray()
        self.cases = []
        self.decisions = Counter()
        self.controls = []

    def count(self):
        return len(self.answers)//ROW

    def add(self, op, arg, raw, code, snapshot):
        check(len(snapshot) == ROW-1 and len(raw) <= 1514, "invalid answer or event")
        self.payload.extend(pack(">BBH", op, arg, len(raw)) + raw)
        self.answers.extend(bytes([code]) + snapshot)
        self.decisions[code] += 1

    def device(self, n, events, wires):
        model = None
        actions = Counter()
        first = self.count()
        for _, op, peer, raw, action in steps(events, wires):
            if op < 2:
                check(model is None or model.owed is None, "unfinished generation")
                model = History(n, op)
                self.add(op, model.mask(model.preferred), b"", 1, model.encode())
                actions["boots"] += 1
                continue
            frame = decode_ethernet(raw, PROFILE)[2]
            before = model.encode()
            provisional = model.ports[peer].provisional
            code = model.observe(op, peer, frame, action)
            if code in (0, 2, 3, 4, 6):
                check(before == model.encode(), "refusal changed device state")
            if provisional and frame.kind == 4 and op == 2 and code in (1, 5):
                actions["ordinary_proofs"] += 1
            if op in (2, 3) and frame.kind == 3 and code == 1:
                actions["installs"] += 1
            self.add(op, model.peers.index(peer), raw, code, model.encode())
        check(model.ready() and not model.probes() and not model.owed and
              all(p.pending[0] == 0 for p in model.ports.values()), "incomplete final state")
        self.cases[-1]["devices"].append(dict(node=n, start=first, end=self.count(), **actions))
        return model.ports[20-n]

    def project(self, group, folder, case, trial, used):
        rows, wires = join(folder, case, group != "loss", used)
        report = sha256(bounded(folder/"report.json", 65536)).hexdigest()
        source = dict(group=group, case=case, report_sha256=report, devices=[])
        if trial:
            source["archive_sha256"] = trial["archive_sha256"]
        self.cases.append(source)
        ends = {n: self.device(n, rows[n]["events"], wires) for n in (7, 13)}
        check(ends[7].active == ends[13].active and ends[7].sent == ends[13].received and
              ends[13].sent == ends[7].received, "final link disagrees")
        # Validate all four final hops against the observed session and the
        # exact sequence number at the end of each signed history.
        for n in ends:
            final = [decode_ethernet(wires[e[3]], PROFILE)[2] for e in rows[n]["events"]
                     if e[0] >= HALT and e[1] == "tx" and e[2] == 20-n and wires[e[3]][20] in (5, 6)]
            check(sorted(f.kind for f in final) == [5, 6] and
                  all(f.fields["session"] == ends[n].active for f in final) and
                  final[-1].fields["sequence"] == ends[n].sent, "final forwarding")
        source["final_session"] = ends[7].active.hex()

    def control_cases(self):
        """Duplicate a local prefix and vary only the event presented to the device."""
        first = self.cases[0]["devices"][0]
        offset = 32
        history = []
        for i in range(first["end"]):
            op, arg = self.payload[offset:offset+2]
            size = int.from_bytes(self.payload[offset+2:offset+4], "big")
            raw = self.payload[offset+4:offset+4+size]
            answer = self.answers[i*ROW:(i+1)*ROW]
            history.append((op, arg, raw, answer[0], answer[1:]))
            offset += 4+size
        check(first["node"] == 7 and first["start"] == 0, "control source")
        # Distinct controls start from a reset and stop at the isolated decision.
        for label, direction, kind, op, code in (
                ("upstream-challenge", 2, 2, 4, 0), ("upstream-confirm", 2, 3, 4, 0),
                ("owed-wrong-port", 3, 3, 3, 0), ("repeated-receive", 2, 5, 2, 4),
                ("repeated-send", 3, 6, 3, 4)):
            i = next(i for i, (operation, _, frame, result, _) in enumerate(history)
                     if operation == direction and result == 1 and frame[20] == kind)
            end = i+int(code == 4)
            start = self.count()
            for item in history[:end]:
                self.add(*item)
            _, port, raw, _, _ = history[i]
            self.add(op, port ^ int(label == "owed-wrong-port"), raw, code, history[end-1][4])
            self.controls.append(dict(label=label, start=start, end=self.count(), source=i))


def build():
    run, used = Exercise(), set()
    for group, directory, case, trial in recorded():
        run.project(group, directory, case, trial, used)
    check(len(run.cases) == 41 and len(used) == 41*84, "capture count or public key coverage")
    decisions = dict(sorted(run.decisions.items()))
    devices = [d for item in run.cases for d in item["devices"]]
    ordinary = sum(d.get("ordinary_proofs", 0) for d in devices)
    check(len(devices) == 82 and decisions[2] == 36 and decisions[6] == 13 and
          decisions[7] > 0 and ordinary == 1, "recovery coverage")
    observed = run.count()
    run.control_cases()
    spec = bounded(HERE/"link-exercise.md", 32768)
    wire = bounded(ROOT/"docs/proposals/bcp-0.2/wire-format.json", 65536)
    token = sha256(spec + run.payload).digest()
    template = token + b"\xff"*len(run.answers)
    task = {"START.md": spec, "wire-format.json": wire, "task.bin": token + run.payload,
            "answer-template.bin": template}
    summary = dict(exercise=token.hex(), trials=len(run.cases), devices=len(devices),
                   public_keys=len(used), boots=sum(d["boots"] for d in devices),
                   installs=sum(d["installs"] for d in devices), ordinary_proofs=ordinary,
                   observations=observed, decisions=decisions, records=run.count(),
                   final_hops=len(run.cases)*4, controls=run.controls, sources=run.cases)
    review = {"START.md": bounded(HERE/"link-review.md", 16384),
              "expected.bin": token + run.answers, "sources.json": shared.encoded(summary),
              "check.py": bounded(HERE/"check_links.py", 16384)}
    return shared.archive(task), shared.archive(review)


if __name__ == "__main__":
    shared.write(build)
