"""Inject one delivery loss into the ROUTE-007 in-memory queue, preserving sender success."""
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path.cwd()/"experiments/route-007"))
import test_seven_nodes as sim
from profile7 import HALT, PROFILE, check
from bcp.wire import Reject, decode_ethernet

NAMES = ("control", "HELLO", "CHALLENGE", "CONFIRM", "ROUTE")
PAIR = (7, 13)


def trial(mode, omit, other=False):
    a, b = PAIR[::-1] if (mode == "passive") ^ other else PAIR
    target = (b, a) if omit == 2 else (a, b)
    actual_boot, actual_rx = sim.Router.boot, sim.Router.rx
    actors, sessions, old, frames, failed = {}, {}, {}, {}, {}
    installed, sent, dropped, discarded = set(), [], [], []
    stats = dict(case=mode, loss=NAMES[omit])

    def snapshot():
        def identify(n, p):
            key = actors[n].sessions.get(p)
            check(key is None or key in actors[n].core._sessions, "speaker/core disagree")
            return sessions[key] if key else "missing"
        return [identify(7, 13), identify(13, 7)]

    def boot(self, generation):
        actual_boot(self, generation)
        n = self.n
        if n not in PAIR:
            return
        if generation:
            old[n] = actors[n].sessions[20-n]
        actors[n] = self
        if generation:
            return
        p = 20-n
        port = self.ports[p]
        original_send = port.send

        def transmit(raw):
            now = sim.worker.clock()
            k = raw[20]
            f = decode_ethernet(raw, PROFILE)[2].fields
            if k == 3:
                check(f["session"] not in sessions, "repeated session")
                sessions[f["session"]] = "old" if now < HALT else "new"+str(len(sessions))
            if now > HALT:
                if k <= 3:
                    tx = [now, n, p, NAMES[k]]
                    sent.append(tx)
                    if k == omit and (n, p) == target and not dropped:
                        dropped.append(tx)
                        return len(raw)
                elif k == 4:
                    frames[sim.digest(raw).hex()] = sessions[f["session"]]
            return original_send(raw)

        port.send = transmit
        check(port.send is transmit, "port injection hook")
        installed.add((n, p))

    def receive(self, peer):
        now = sim.worker.clock()
        relevant = now > HALT and self.n in PAIR and peer == 20-self.n
        try:
            actual_rx(self, peer)
        except (ValueError, Reject) as exc:
            last = self.log["events"][-1]
            failed.update(at=now, receiver=self.n, sender=peer,
                          error=getattr(exc, "code", str(exc)),
                          frame_session=frames.get(last[3]) if relevant else None)
            raise
        if relevant:
            last = self.log["events"][-1]
            if last[1] == "reject":
                discarded.append([now, self.n, last[-1], frames.get(last[3])])

    with patch.object(sim.Router, "boot", boot), patch.object(sim.Router, "rx", receive):
        check(sim.Router.boot is boot and sim.Router.rx is receive, "missing hook")
        try:
            _, rows, _ = sim.simulate(mode)
        except (ValueError, Reject):
            if not failed:
                raise
            stats["failure"] = failed
        else:
            picks = []
            for n in (1, 2):
                events = rows[n]["events"]
                check({(e[2], e[3]) for e in events if e[1] == "deliver" and e[2] == 3}
                      == {(3, 5), (3, 6)}, "final exchange")
                choice, = [e for e in events if e[1] == "choose" and e[2:4] == [3, 5]]
                picks.append(choice[-2:])
            stats["final_cost_count"] = picks
    check(installed == {(7, 13), (13, 7)} and set(old) == set(sim.FAIL[mode])
          and all(sessions[s] == "old" for s in old.values()), "pre-failure link")
    check(len(dropped) == int(bool(omit)), "missing injection")
    stats.update(dropped=dropped, tx=sent, discarded=discarded, state_7_13=snapshot())
    if not omit:
        check(stats["state_7_13"] == ["new1", "new1"] and
              stats["final_cost_count"] == [[7, 12], [7, 12]], "control")
    return stats


if __name__ == "__main__":
    for case in ("single", "passive", "cross"):
        for kind in range(4):
            print(json.dumps(trial(case, kind)), flush=True)
    print(json.dumps(trial("cross", 1, other=True)), flush=True)
