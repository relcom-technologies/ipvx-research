"""Run signed offline exchanges with effective rules from the local EVM."""
from collections import Counter
from contextlib import ExitStack, closing
from itertools import product
from pathlib import Path
from secrets import token_bytes
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from grant_contracts import BACKUP, CASES, FIXTURE, PRIMARY, PROFILE, check, digest, views
from capture_reader import bounded, document
from profile8 import canonical
from grants import PairedOutbox
from gap import Outbox, Reject
from gap_trial import OFFER, REFRESH
from path_queue import TwoPaths, build, elapsed, message, payload, response, uint
from fresh_return import FreshReturn
from transit_queue import Core, Journal, advertise, mac
from topology import encrypt, sign


class ContractRun(TwoPaths):
    """Reuse the local queue with all fourteen actors inside the process."""

    def __init__(self, stack, state, links, rights):
        self.state, self.snapshot = state, state.packet
        self.links, self.rights = links, rights
        self.point = self.snapshot.checkpoint
        self.sent, self.sessions, self.frames = Counter(), {}, []
        self.sign, self.core, self.stopped = {}, {}, None
        for n in PRIMARY+BACKUP[1:-1]:
            journal = stack.enter_context(closing(Journal()))
            self.sign[n] = sign(n)
            self.core[n] = Core(PROFILE, n, mac(n), state, journal,
                                decryption_key=encrypt(n) if n in (1, 2) else None)

    def announce(self, path, at):
        # The registry supplies the rule IDs, including those in signed suffixes.
        issued, nonce = elapsed(at)["now"], token_bytes(32)
        result = None
        for index, (a, b) in enumerate(zip(path, path[1:])):
            options = {}
            if index:
                edge = self.links[a, path[index-1]]
                options = dict(suffix=result.frame, edge=(edge, self.snapshot.edges[edge].version),
                               view=self.core[a].state)
            frame = advertise(PROFILE, self.point, self.snapshot.nodes[a], self.sign[a],
                              *self.counter(a, b), nonce, issued, issued+30, **options)
            result = self.receive(a, b, self.send(a, b, frame, at), at)
            check(result.action == "CACHE_ROUTE" and result.frame.fields["path"] == path[index::-1],
                  "signed EVM route")

    def emit(self, selected, kind, msg, request, plain, at):
        route = selected.nodes
        a, b = route[0], route[-1]
        now = elapsed(at)["now"]
        policy = self.snapshot.connections[self.rights[a, b]]
        check(selected.session == self.sessions[a, route[1]], "first hop")
        return build.packet(PROFILE, kind, self.point, self.snapshot.nodes[a], self.snapshot.nodes[b],
                            policy, msg, token_bytes(32), plain, route, selected.edges,
                            *self.counter(a, route[1]), 0, self.sign[a], self.sign[a],
                            encrypt(b).public_key(), issued=now, expires=now+60, request_hash=request)

    def exchange(self, origin, start, flow, back):
        dst = 3-origin
        msg, body = start.message, start.body
        request = digest(body)
        check((msg, body) == (message(origin, 11), payload(origin, 11)) and
              start.route.nodes == (PRIMARY if origin == 1 else PRIMARY[::-1]), "released block")
        data = self.forward(start.route, 5, msg, request, body, REFRESH, False)
        check(data.disposition == "NEW", "expected a single write")
        plain = build.receipt_plaintext(origin, msg, request, 2, request)
        answer = response(self.core[dst], back, data.frame.fields["path"], len(plain)+16,
                          up=self.up(dst), **elapsed(REFRESH))
        receipt = self.forward(answer, 6, msg, request, plain, REFRESH, False)
        check(flow.finish(REFRESH, receipt), "completion")

    def prepare(self, origin, policy):
        for route, t in ((PRIMARY, 100_000), (BACKUP, 1_250_000)):
            for a, b in zip(route, route[1:]):
                self.complete(a, b, self.begin(a, b, t, t), t, False)
        check(len(self.sessions) == 28 and len(set(self.sessions.values())) == 14, "link count")
        for route in (PRIMARY, PRIMARY[::-1], BACKUP, BACKUP[::-1]):
            self.announce(route, 1_500_000)
        dst = 3-origin
        flow = FreshReturn(self.core[origin], dst, (self.rights[origin, dst], 1))
        back = (self.rights[dst, origin], 1)
        box = Outbox(flow) if policy == "original" else PairedOutbox(flow, back)
        msg, body = message(origin, 11), payload(origin, 11)
        check(box.offer(OFFER, REFRESH+1, msg, body, up=self.up(origin),
                        now=elapsed(OFFER)["now"], clock_trusted=True) is None
              and box.waiting is not None and flow.pending is None and len(self.frames) == 70,
              "unavailable at offer")
        return flow, back, box

    def run(self, origin, policy, latest):
        flow, back, box = self.prepare(origin, policy)
        dst = 3-origin
        msg, body = message(origin, 11), payload(origin, 11)
        for route in (PRIMARY, PRIMARY[::-1]):
            self.announce(route, REFRESH)
        now = elapsed(REFRESH)["now"]
        for core in self.core.values():
            latest.check(PROFILE, self.point, now)
            core.journal.checkpoint(latest.latest.checkpoint, latest.attestation.latest_extends_saved)
            core.state = latest

        current = dict(up=self.up(origin), now=now, clock_trusted=True)
        try:
            start = box.wake(REFRESH, **current)
        except Reject as err:
            outcome = err.code
        else:
            check(start is not None, "unexpected wait after publication")
            self.exchange(origin, start, flow, back)
            outcome = "confirmed"
        sent = int(outcome == "confirmed")
        check(box.waiting is None and flow.pending is None and box.wake(REFRESH, **current) is None,
              "request retained")
        a, b, h = uint(origin, 32), uint(dst, 32), digest(body)
        for n, core in self.core.items():
            db = core.journal.db
            check(db.execute("SELECT source,destination,message,request,plaintext FROM requests").fetchall()
                  == [(a, b, msg, h, body)]*(sent and n == origin) and
                  db.execute("SELECT source,message,request FROM deliveries").fetchall()
                  == [(a, msg, h)]*(sent and n == dst) and
                  db.execute("SELECT source,message,phase,result,error FROM receipts").fetchall()
                  == [(a, msg, 2, digest(h), None)]*(sent and n == origin), "application journals")
        check(len(self.frames) == 84+14*sent, "wire count")
        return outcome


def contracts(out):
    """The offline preload applies to the compiler, EVM and all test calls."""
    source = out/"registration.json"
    pairs = [[n.signing_key.hex(), n.encryption_key.hex()] for n in FIXTURE.values()]
    with source.open("xb") as f:
        f.write(canonical(pairs)+b"\n")
    dest = out/"effective.json"
    with dest.open("xb") as f:
        subprocess.run(["node", "--import", "./contracts/bcp02/test/offline.mjs",
                        HERE/"grant_evm.mjs", source.resolve()], cwd=HERE.parents[1],
                       stdout=f, check=True, timeout=180)
    return document(bounded(dest, 1 << 20))


def trial(out):
    out.mkdir(mode=0o700)
    records = contracts(out)
    states, links, rights = views(records)
    observations = []
    for case, src, policy in product(CASES, (1, 2), ("original", "paired")):
        print("starting", case, src, policy, flush=True)
        with ExitStack() as stack:
            run = ContractRun(stack, states["same"], links, rights)
            outcome = run.run(src, policy, states[case])
            label = f"{case}-{src}-{policy}"
            with (out/(label+".json")).open("xb") as stream:
                stream.write(canonical(run.frames)+b"\n")
        expected = "confirmed" if case == "same" or policy == "paired" and case in (
            "enroll", "advance", "unused") else "KEY_REVOKED" if case == "owner" else "POLICY_DENIED"
        check(outcome == expected, "unexpected EVM decision")
        schedule = [[*r[:4], bytes.fromhex(r[4])[20], len(r[4])//2] for r in run.frames]
        observations.append([label, outcome, len(schedule), digest(canonical(schedule)).hex()])
        print("observed", label, outcome, len(schedule), flush=True)
    sends = sum(row[2] for row in observations)
    confirmed = sum(row[1] == "confirmed" for row in observations)
    check((len(observations), sends, confirmed) == (32, 2828, 10), "EVM totals")
    return dict(trials=32, frames=sends, confirmed=confirmed, discarded=32-confirmed,
                effective=digest(canonical(records)).hex(), observations=observations)


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: grant_evm.py NEW_DIRECTORY")
    dest = Path(sys.argv[1])
    result = trial(dest)
    with (dest/"observed.json").open("xb") as stream:
        stream.write(canonical(result)+b"\n")
    print("verified effective grants", digest(canonical(result)).hex())
