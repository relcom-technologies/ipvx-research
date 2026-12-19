"""Run one private-pipe series with eight local time domains on each alternate."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import local18 as local
import model18 as contract
import registry17
import run17
import run15
from topology import check


class Exchange(run17.Trial):
    def __init__(self, lab, paths, ends, row, tools, folder, stack, trace):
        super().__init__(lab, paths, ends, row, (tools/"peer", tools/"relay.so"), folder, stack, trace)
        self.nodes = paths[1]["nodes"]
        self.guards = []
        self.checked = False
        for index in range(8):
            language = "c" if (index+lab.source) % 2 else "go"
            work = folder/f"gate-{index}"
            work.mkdir(mode=0o700)
            proc = stack.enter_context(run15.process([tools/("gate-"+language)], work)).process
            guard = local.Local(index, self.contexts, self.nodes, row, (language, proc))
            check(guard.submit(contract.OPEN, 0, until=paths[1]["until"], refresh=True),
                  "local opening refused")
            self.guards.append(guard)

    def refresh(self, start):
        super().refresh(start)
        _, now, expiry, _ = self.row["grants"][-1]
        for gate in self.guards:
            op = contract.OBSERVE if expiry is None else contract.EXTEND
            check(gate.submit(op, now, until=expiry or 0), "alternate lease refused")

    def decide(self, index, frame, side, final):
        # The local queue owns the bytes across both decisions.
        guard = self.guards[index]
        guard.stage(frame)
        target = local.TARGETS.get(self.mode, 4)
        change = index == target and final and side == int(target in (3, 0))
        at = self.hard-1 if index == 0 and side and not change else local.RETRY
        output = guard.release(at, self.mode if change else None)
        if change:
            check(not self.checked, "repeated forced read")
            self.checked = True
            for other in self.guards:
                ok = other.submit(contract.OBSERVE, at)
                check(ok == (other is not guard or output is not None), "nonlocal queue effect")
        return output

    def alternate(self, frame, side, final):
        raw = bytes.fromhex(frame)
        order = list(range(8))[::-1 if side else 1]
        for j, index in enumerate(order):
            if 0 < index < 7:
                relay = self.chains[1][index-1]
                raw = relay.frame(side, local.RETRY, raw)
                check(relay.current(local.RETRY), "underlying lease expired")
            raw = self.decide(index, raw, side, final)
            if raw is None:
                return None
            if j < 7:
                check(self.lab.up_link(self.nodes[index], self.nodes[order[j+1]]), "link unavailable")
                self.stream.write(run17.PACKET.pack(*divmod(local.RETRY, 1_000_000), len(raw), len(raw)))
                self.stream.write(raw)
        return raw.hex()

    def batch(self, now, lane, first):
        if lane == 0:
            return super().batch(now, lane, first)
        check(now == local.RETRY and lane == 1 and first == run17.TAIL, "unexpected retry")
        result = self.call("tx", op="send", now=now)
        check(result["lane"] == 1 and len(result["frames"]) == 2, "wrong retry")
        for i, frame in enumerate(result["frames"]):
            pending = self.alternate(frame, 0, bool(i))
            if pending is None:
                return
            reply = self.call("rx", op="data", lane=lane, now=now, frames=[pending])
            check(bool(reply["ack"]) == bool(i), "receiver position")
        ready = self.alternate(reply["ack"], 1, True)
        if ready is not None:
            result = self.call("tx", op="ack", lane=lane, now=self.hard-1, frame=ready)
            check(result["end"] == run17.TOTAL and result["digest"] == self.row["sha256"],
                  "unverified final ACK")

    def expire(self):
        check(self.checked, "missed forced read")
        for gate in self.guards:
            gate.finish()
        for role in ("tx", "rx"):
            self.call(role, op="finish", now=self.hard)
        check(not self.ports, "unterminated file worker")


def trial(tools, root, source, mode, payload, seen):
    from verify18 import read

    case = root/f"{source}-{mode}"
    case.mkdir(mode=0o700)
    row = dict(source=source, mode=mode, sha256=sha256(payload).hexdigest(),
               logs=[], reads=[], grants=[], events=[], exits={})
    stage = "opening"
    try:
        with run15.bounded():
            with ExitStack() as stack:
                lab = registry17.Opening(source, "before", stack)
                stack.callback(run15.save, case/"control.json", lab.report)
                stack.callback(run15.write_new, case/"control.pcap", lab.capture)
                paths, ends = lab.admit(payload)
                folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                for name in ("tx", "rx"):
                    (folder/name).mkdir(mode=0o700)
                run15.write_new(folder/"tx"/"input", payload)
                stage = "provision"
                with ExitStack() as children:
                    trace = children.enter_context((case/"bulk.pcap").open("xb"))
                    observer = Exchange(lab, paths, ends, row, tools, folder, children, trace)
                    stage = "transfer"
                    observer.exchange()
                stage = "compare"
                for path in (folder/"tx"/"input", folder/"rx"/"received"):
                    check(list(path.parent.iterdir()) == [path] and not path.is_symlink()
                          and path.is_file() and path.read_bytes() == payload, "file mismatch")
                row["file_sha256"] = sha256((folder/"rx"/"received").read_bytes()).hexdigest()
                run15.save(case/"trial.json", row)
            stage = "replay"
            return read(root, source, mode, seen=seen)
    except BaseException as exc:
        run15.save(case/"stopped.json", dict(stage=stage, error=type(exc).__name__, partial=row))
        raise


def series(tools, root):
    check(tools.is_absolute() and all((tools/name).is_file()
          for name in ("gate-go", "gate-c", "peer", "relay.so")), "tool paths")
    inputs = run15.public_files()
    root.mkdir(mode=0o700)
    for source, payload in inputs.items():
        run15.write_new(root/f"input-{source}", payload)
    seen = set()
    for source, mode in local.CASES:
        print(source, mode, flush=True)
        result = trial(tools, root, source, mode, inputs[source], seen)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: run18.py ABSOLUTE_TOOLS_DIRECTORY NEW_DIRECTORY")
    series(Path(sys.argv[1]), Path(sys.argv[2]))
