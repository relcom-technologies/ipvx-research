"""Exercise abrupt sender process exits using only synthetic local packets."""
from contextlib import ExitStack, closing
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recovery import ReportingJournal
from settlement_run import (EFFECTIVE, Pair, T, bounded, cases, check, digest, document,
                            payload, uint, views)

EXIT = dict(before=71, saved=72, shown=73, acked=74, control=75)


def cuts():
    by_id = {c.number: c for c in cases()}
    for offset in (0, 80):
        for number, at in ((3, 1_999_999), (3, 2_500_000), (3, 2_750_000),
                           (15, 2_000_000), (31, 2_250_000)):
            for cut in ("before", "saved", "shown", "acked"):
                yield by_id[number+offset], at, cut
        for number, at in ((31, 2_750_000), (59, 2_400_000), (60, 2_500_000)):
            yield by_id[number+offset], at, "control"


class SenderJournal(ReportingJournal):
    cut = None

    def stop(self, point):
        if self.cut == point:
            os._exit(EXIT[point])

    def after_observation(self):
        check(self.db.in_transaction, "expected receipt transaction")
        self.stop("before")


class Sender(Pair):
    def arrive(self, delta):
        db = self.core[self.src].journal
        if delta == self.target:
            db.cut = self.cut
        with db.receiving(self.src, T+delta, self.reports.records):
            super().arrive(delta)
        check(self.arrivals[-1] in list(self.case.arrivals()), "arrival outcome")
        check(not db.db.in_transaction, "unfinished transaction")
        db.stop("saved")
        for src, msg, phase in db.pending():
            print(src, msg.hex(), phase, flush=True)
            db.stop("shown")
            db.acknowledge(src, msg, phase)
        db.stop("acked")
        db.stop("control")
        check(delta < self.target, "missed cut")


def worker(source, path, index):
    case, at, cut = list(cuts())[index]
    raw = bounded(source, 128 << 10)
    check(digest(raw).hex() == EFFECTIVE, "expected pinned readings")
    with ExitStack() as stack:
        trial = Sender(stack, *views(document(raw)), case)
        trial.target, trial.cut = at, cut
        trial.core[case.src].journal = stack.enter_context(closing(SenderJournal(path)))
        trial.measure()
    raise AssertionError("sender did not stop")


def recover(path, case, at, cut, observed):
    # The recovering application knows the two IDs. It gets no remote state.
    src = case.src
    ids = {n: case.identifier(n) for n in "XY"}

    def snapshot(db):
        return [v for msg in ids.values() for v in db.restored(src, msg)]

    with closing(ReportingJournal(path)) as db:
        state = snapshot(db)
        pending = db.pending()
        for event in pending:
            db.acknowledge(*event)
    with closing(ReportingJournal(path)) as db:
        check(state == snapshot(db) and not db.pending(), "second reopen")
        check(db.db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "journal integrity")
        requests = db.db.execute("SELECT * FROM requests").fetchall()
        receipts = db.db.execute("SELECT * FROM receipts").fetchall()

    # Compare only after both reads. Never supply the prediction to recovery.
    body = payload(src, 11)
    source, dest, h = uint(src, 32), uint(3-src, 32), digest(body)
    expected = [(source, dest, ids[n], h, body) for n in ("XY" if at >= 2_100_000 else "X")]
    check(sorted(requests) == sorted(expected), "request rows")
    phases, seen, queued = {}, [], []
    for t, name, _, phase, action in case.arrivals():
        if action != "RECEIPT" or t > at or (t == at and cut == "before"):
            continue
        if phase <= phases.get(name, 0):
            continue
        phases[name] = phase
        event = (src, ids[name], phase)
        if t < at or cut != "saved":
            seen.append(event)
        if t == at and cut in ("saved", "shown"):
            queued.append(event)
    expected = [(source, ids[n], p, digest(h if p == 2 else b""), None)
                for n, p in phases.items()]
    check(sorted(receipts) == sorted(expected), "receipt rows")
    check(observed == "".join(f"{s} {m.hex()} {p}\n" for s, m, p in seen).encode("ascii")
          and pending == queued, "application events")
    key = "-"
    if pending:
        _, msg, phase = pending[0]
        key = ("X" if msg == ids["X"] else "Y") + ("A" if phase == 1 else "C")
    return " ".join(map(str, (case.number, at, cut, *state, len(seen), key)))+"\n"


def run(source, output):
    with output.open("xb") as answers:
        for index, (case, at, cut) in enumerate(cuts()):
            print(case.number, at, cut, flush=True)
            with TemporaryDirectory(dir=output.parent) as temp:
                path = Path(temp)/"sender.db"
                result = subprocess.run([sys.executable, "-IB", __file__, "worker",
                                         source, path, str(index)], stdout=subprocess.PIPE,
                                        stdin=subprocess.DEVNULL, timeout=30)
                check(result.returncode == EXIT[cut], "wrong stop")
                line = recover(path, case, at, cut, result.stdout)
                answers.write(line.encode("ascii"))
                answers.flush()


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "worker":
        worker(Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]))
    else:
        check(len(sys.argv) == 3, "usage: recovery_run.py EFFECTIVE_JSON NEW_ANSWER")
        run(Path(sys.argv[1]), Path(sys.argv[2]))
