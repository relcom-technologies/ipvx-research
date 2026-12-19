"""One-decision-at-a-time renewal under three simulated update channels."""
from contextlib import ExitStack
from pathlib import Path
from secrets import randbelow
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-011")]
from issuer12 import Issuer
from run11 import write
from path11 import PathLab
from relay9 import devices
from bootstrap import require
from bcp.wire import Reject


class Channel:
    """The channel controls only the arrival of public registry updates."""

    def __init__(self, mode, path, *, recovery=False):
        self.mode, self.path = mode, path
        self.recovery = recovery
        self.refresh = None
        self.samples, self.events, self.pending = [], [], {}

    def publish(self, height, ms, first_withdrawal):
        if height == first_withdrawal:
            if self.mode == "late":
                self.pending[ms+750] = height
                return
            if self.mode == "gap":
                return
        if self.mode == "gap" and first_withdrawal and height == first_withdrawal+1:
            for offset, h in enumerate((height, None, height-1, None, height, height-1)):
                self.pending[ms+offset] = h
        else:
            self.pending[ms] = height

    def observe(self, ms, issued):
        p = self.path
        p.tick(ms)
        installed = False
        if ms in self.pending:
            height = self.pending.pop(ms)
            if height is None:
                p.reader.reopen()
                result = "REOPENED"
            else:
                try:
                    result = p.reader.update(issued[height-1][p.r])
                except ValueError as exc:
                    if str(exc) not in ("gap", "rollback"):
                        raise
                    result = str(exc)
            installed = result == "INSTALLED"
            self.events.append(dict(ms=ms, height=height, result=result, **p.reader.state()))
        if ms == 3000:
            p.release()
        observation, binding = p.reader.observe()
        restored = self.recovery and installed and self.refresh is not None and ms-self.refresh > 5000
        if (ms % 1000 == 0 or restored) and binding is not None and (
                self.refresh is None or ms-self.refresh >= 4000):
            p.renew()
            self.refresh = ms

        pair = []
        for src in (1, 2):
            before = len(p.sent), len(p.log["probes"])
            try:
                pair.append(p.probe(src))
            except Reject as err:
                require(err.code == "NO_AUTHORIZED_ROUTE"
                        and before == (len(p.sent), len(p.log["probes"])), "unexpected refusal")
                p._idle()
                pair.append(err.code)
        self.samples.append(dict(ms=ms, guard=observation["code"], decisions=pair,
                                 **p.reader.state()))

    def result(self):
        require(not self.pending, "undelivered update")
        return dict(events=self.events, samples=self.samples, path=self.path.result())


def deployment(root, source, home, stack, replay, recovery):
    actors, _ = devices()
    issuer = Issuer(home, actors)
    issued = [issuer.issue(0, 0)]
    channels = []
    for relay in (3, 4):
        for mode in ("direct", "late", "gap"):
            p = stack.enter_context(PathLab(source, relay, issuer.local, actors, issuer.enrollment,
                                           issuer.first_votes))
            require(bytes.fromhex(p.log["initial_update"]) == issued[0][relay], "initial grant")
            channels.append(Channel(mode, p, recovery=recovery))

    # Only the driver sees pending delivery times. The witnesses see the
    # current action, the certified prefix and no schedule. Draw the next
    # gap after the current traffic has been handled.
    remaining = [1, 2, 2, 3, 4, 5]
    ticks = set(range(3000, 24001, 1000)) | {24499, 24500}
    next_issue, previous, withdrawal = 3000, 0, None
    while ticks:
        ms = min(ticks)
        ticks.remove(ms)
        issuing = ms == next_issue
        if issuing:
            h = len(issued)+1
            if h >= 3 and withdrawal is None:
                stop = replay["withdrawal"] == h if replay else randbelow(8-h) == 0
                if stop:
                    withdrawal = h
                    ticks.update((ms+749, ms+750))
                    # A deadline before this tick has already been sampled.
                    ticks.update(t for t in (previous+4499, previous+4500) if t > ms)
            elif withdrawal is not None and h == withdrawal+1:
                ticks.update(range(ms+1, ms+6))
            issued.append(issuer.issue(ms//1000, source if withdrawal else 0))
            for channel in channels:
                channel.publish(h, ms, withdrawal)
            previous = ms

        for channel in channels:
            channel.observe(ms, issued)
        if issuing:
            next_issue = None
            if remaining:
                gap = (replay["issued_ms"][len(issued)]-ms)//1000 if replay else (
                    remaining[randbelow(len(remaining))])
                remaining.remove(gap)
                if gap == 5:
                    ticks.update((ms+4499, ms+4500))
                next_issue = ms+1000*gap

    require(len(issued) == 8 and withdrawal is not None and not remaining, "incomplete series")
    write(root/f"chain-{source}.json", dict(local=issuer.local.hex(),
          enrollment=issuer.enrollment.hex(), updates=[[u[r].hex() for r in (3, 4)] for u in issued]))
    for channel in channels:
        write(root/f"{source}-{channel.path.r}-{channel.mode}.json", channel.result())


def run(root, replay=None, *, recovery=False):
    """Use replay only for a separately identified repeat with fresh credentials."""
    require(root.is_absolute(), "absolute path")
    root.mkdir(mode=0o700)
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home, ExitStack() as stack:
            deployment(root, source, Path(home), stack, replay[source-1] if replay else None, recovery)
        require(not Path(home).exists(), "private directory remains")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: run12.py NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    run(Path(sys.argv[1]))
    print("Both deployments finished. Verify the public directory before use.")
