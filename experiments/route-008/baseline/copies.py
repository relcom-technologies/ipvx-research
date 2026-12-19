"""Model ROUTE-007 with two physical transmissions of one signed restart CONFIRM.

Run from repository root with python -I -B. Each row of occurrences records
[original number, copy index, sender, peer, TX us, RX us, outcome, floor count].
Each endpoint delivery records [RX us, endpoint, attempt, frame kind].
No payload, session identifier or private key is exported. A no-loss
duplicate must fail in Core after the first reception installed the session.
"""
from contextlib import ExitStack, closing
from heapq import heappop, heappush
from itertools import count
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path.cwd()/"experiments/route-007"))
from test_seven_nodes import identities, Router, worker, Journal
from profile7 import (FAIL, PEERS, PEER_LINKS, ATTEMPTS, REFRESH, HELLO, REOPEN, RETRY,
                      HALT, GAP, END, PROFILE, affected, check, startup)
from bcp.wire import Reject, decode_ethernet, digest

COPY_DELAY = 100_000
OMIT = {"none": (), "first": (0,), "second": (1,), "both": (0, 1)}


def run(mode, loss, delay=COPY_DELAY):
    failed = FAIL[mode]
    target = (13, 7) if mode == "passive" else (7, 13)
    now = 0
    links, actors, blocked = {}, {}, {}
    jobs, serial = [], count()
    keys, roster = identities()
    originals, receipts, records = {}, {}, []
    initial, endpoints, deliveries, choices, rejects = {}, {}, [], [], []
    failure = None
    target_id = None

    def schedule(at, n, action, arg=None):
        heappush(jobs, (at, next(serial), n, action, arg))

    def saved(actor):
        return (actor.sessions.copy(), actor.core._sessions.copy(),
                actor.core._floors.copy(), actor.seq.copy())

    class Port:
        def __init__(self, n, peer):
            self.n, self.peer, self.waiting = n, peer, None

        def send(self, raw, repeat=None):
            nonlocal target_id
            a, b = self.n, self.peer
            row = None
            if raw[20] == 3:
                f = decode_ethernet(raw, PROFILE)[2].fields
                sid = f["session"]
                check(actors[a].sessions[b] == sid and sid in actors[a].core._sessions and
                      sid not in actors[a].core._challenges, "uncommitted local CONFIRM")
                if now < HALT:
                    initial[frozenset((a, b))] = sid
                else:
                    check(actors[a].recovering, "unexpected surviving initiator")
                    if repeat is None:
                        check(sid != initial[frozenset((a, b))] and sid not in originals,
                              "new transcript")
                        index = len(originals)+1
                        originals[sid] = (index, self, raw, now)
                        schedule(now+delay, a, "repeat", (self, raw, index))
                        if (a, b) == target and target_id is None:
                            target_id = index
                    else:
                        index, port, first, at = originals[sid]
                        check(index == repeat and self is port and raw == first and now == at+delay,
                              "copy changed")
                    copy = int(repeat is not None)
                    row = [index, copy, a, b, now, None, None, None]
                    records.append(row)
                    if index == target_id and copy in OMIT[loss]:
                        row[6] = "lost"
                        return len(raw)
            schedule(now+100, b, "rx", (a, raw, row))
            return len(raw)

        def recvfrom(self, limit):
            raw, self.waiting = self.waiting, None
            check(len(raw) <= limit, "frame size")
            return raw, (f"r{self.n}p{self.peer}", 0x88b5, int(raw[0] == 255))

    def ingest(n, peer, raw, row):
        actor = actors[n]
        port = links[n][peer]
        port.waiting = raw
        if row is not None:
            row[5] = now
            check(row[2:4] == [peer, n] and now == row[4]+100, "arrival binding")
            sid = decode_ethernet(raw, PROFILE)[2].fields["session"]
            prior = receipts.get((actor, port))
            before = saved(actor)
        try:
            actor.rx(peer)
        except Reject as err:
            if row is None:
                raise
            check(prior == (raw, sid) and row[1] == 1 and err.code == "AUTH_FAILED"
                  and actor.sessions.get(peer) == sid and sid in actor.core._sessions
                  and before == saved(actor), "rejection is not an unchanged duplicate")
            check(actor.log["events"][-1][1:] == ["rx", peer, digest(raw).hex()],
                  "duplicate reception")
            row[6:] = [err.code, len(actor.core._floors)]
            return
        if row is not None:
            check(prior is None and actor.sessions.get(peer) == sid
                  and sid in actor.core._sessions and sid not in before[1]
                  and actor.log["events"][-1][1:] == ["rx", peer, digest(raw).hex()],
                  "missing or repeated admission")
            receipts[actor, port] = raw, sid
            row[6] = "admit"
        elif now >= HALT and actor.log["events"][-1][1] == "reject":
            _, _, sender, _, reason = actor.log["events"][-1]
            check(sender == peer, "rejected frame identity")
            if raw[20] == 4:
                sid = decode_ethernet(raw, PROFILE)[2].fields["session"]
                era = "old" if sid == initial[frozenset((n, peer))] else "unconfirmed"
                check(era == "old" or loss == "both", "new-session rejection")
                rejects.append([now, n, peer, reason, era])
            else:
                check(mode == "shared" and raw[20] == 1 and reason == "POLICY_DENIED",
                      "unexpected HELLO rejection")

    with ExitStack() as stack:
        stack.enter_context(patch.object(worker, "clock", lambda: now))
        stack.enter_context(patch("socket.socket", side_effect=AssertionError))
        journals = {n: stack.enter_context(closing(Journal())) for n in PEERS}
        for n in PEERS:
            links[n] = {p: Port(n, p) for p in PEER_LINKS[n]}
            schedule(startup(n), n, "boot", 0)
            if n in failed:
                schedule(HALT, n, "halt")
            schedule(END, n, "finish")
        while jobs:
            now, _, n, action, arg = heappop(jobs)
            if action == "boot":
                config = dict(origin=0, roster=roster, restart=n in failed)
                actor = Router(n, keys[n-1], links[n], config, journals[n])
                actors[n] = actor
                actor.boot(arg)
                if arg:
                    blocked[n] = []
                schedule(now+(REOPEN if arg else HELLO), n, "hello")
                if n in (1, 2):
                    endpoints[n] = actor
                    for j, t in enumerate(ATTEMPTS):
                        schedule(now+t, n, "send", j)
                    for t in REFRESH:
                        schedule(now+t, n, "export")
            elif action == "hello":
                actor = actors[n]
                for peer in links[n]:
                    if actor.discover(peer) and peer not in actor.sessions:
                        actor.hello(peer)
                for pending in blocked.pop(n, []):
                    ingest(n, *pending)
                if now+RETRY < END and any(actor.discover(p) and p not in actor.sessions
                                           for p in links[n]):
                    schedule(now+RETRY, n, "hello")
            elif action == "repeat":
                port, raw, index = arg
                actor = actors[n]
                before = saved(actor)
                # Physical send only. No second Router.tx or Core.sent_confirm.
                check(port.send(raw, index) == len(raw) and before == saved(actor),
                      "repeat changed sender")
            elif action == "rx":
                if n in blocked:
                    blocked[n].append(arg)
                elif n in actors:
                    try:
                        ingest(n, *arg)
                    except Reject as err:
                        peer, raw, _ = arg
                        if loss != "both" or raw[20] != 4 or err.code != "AUTH_FAILED":
                            raise
                        failure = [now, n, peer, err.code, "ROUTE"]
                        break
            elif action == "send":
                actors[n].send(arg)
            elif action == "export":
                actors[n].export()
            else:
                actor = actors.pop(n)
                check(set(actor.sessions) == set(links[n]), "incomplete generation")
                if action == "halt":
                    schedule(now+500+GAP, n, "boot", 1)
                else:
                    check(action == "finish", "unknown timer")
    for n, endpoint in sorted(endpoints.items()):
        for t, op, *args in endpoint.log["events"]:
            if op == "deliver":
                deliveries.append([t, n, args[0], args[1]])
            elif op == "choose" and args[0:2] == [3, 5]:
                choices.append([n, args[-2], args[-1]])
    deliveries.sort()
    attempts = (1, 2, 3) if failure is None else (1, 2)
    check(sorted(r[1:] for r in deliveries) ==
          [[n, j, k] for n in (1, 2) for j in attempts for k in (5, 6)], "delivery coverage")
    check(len(initial) == 52 and len(records) == 2*len(originals), "handshake inventory")
    check(target_id is not None or loss == "none", "injection")
    for idx, _, _, _ in originals.values():
        first, second = [r for r in records if r[0] == idx]
        check(first[1] == 0 and second[1] == 1 and second[4] == first[4]+delay, "timing")
        expected = ["admit", "AUTH_FAILED"]
        if idx == target_id:
            expected = {"first": ["lost", "admit"], "second": ["admit", "lost"],
                        "both": ["lost", "lost"]}.get(loss, expected)
        check([first[6], second[6]] == expected, "admission sequence")
    if failure is None:
        check(choices == [[1, 7, 12], [2, 7, 12]], "final exchanges")
        check(len(receipts) == len(affected(mode)), "active sessions")
    if loss == "both":
        check((mode == "cross" and failure is None and len(originals) == 4 and
               rejects == [[21_000_400, 13, 7, "AUTH_FAILED", "unconfirmed"]]) or
              (mode in ("single", "passive") and
               failure == [21_000_400, 13, 7, "AUTH_FAILED", "ROUTE"]), "negative control")
    else:
        check(failure is None and not any(r[-1] == "unconfirmed" for r in rejects),
              "unexpected interruption")
    return dict(case=mode, loss=loss, occurrences=records, route_rejections=rejects,
                stopped=failure, deliveries=deliveries, final=choices)


if __name__ == "__main__":
    for case in ("single", "passive", "cross", "shared", "branch"):
        for omission in OMIT if case in ("single", "passive", "cross") else ("none",):
            print(json.dumps(run(case, omission), separators=(",", ":")), flush=True)
