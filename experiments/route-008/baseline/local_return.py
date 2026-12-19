"""A same-team smoke test: can the current rules admit a direct return ROUTE?"""
from pathlib import Path
import sys
import json
from unittest.mock import patch
from secrets import token_bytes

sys.path.insert(0,str(Path.cwd()/"experiments/route-007"))
import test_seven_nodes as sim
from profile7 import PROFILE, FAIL, HALT, affected, check, elapsed
from bcp.wire import decode_ethernet, digest
from runners.bcp02.routes import advertise

def experiment(mode):
    # Test if a direct signed return can be observed through the normal
    # Core, without any special decoding or change to the wire format.
    rx, export = sim.Router.rx, sim.Router.export
    proofs, admitted, times = {}, {}, []
    def receive(self, peer):
        old = self.sessions.get(peer)
        rx(self, peer)
        sid = self.sessions.get(peer)
        t = self.us()
        if t < HALT or not sid or sid == old:
            return
        _, event, sender, h = self.log["events"][-1]
        if event == "tx":
            return
        check(event == "rx" and sender == peer, "unbound response")
        now = elapsed(t)["now"]
        frame = advertise(PROFILE, self.point, self.me, self.sign, sid, self.next_sequence(peer),
                          token_bytes(32), now, now+2)
        check(frame.fields["sequence"] == 1, "unexpected return number")
        self.tx(peer, frame)
        key = self.log["events"][-1][-1]
        check(key not in proofs,"repeat")
        proofs[key] = (self.n, peer, sid, t)
    def forward(self, suffix=None, received_hash=None):
        if suffix is None:
            return export(self, suffix, received_hash)
        f = suffix.fields
        # The local decision uses only the validated suffix and current
        # local session. Normal announcements in this fixture last 30 s.
        if len(f["path"]) != 1 or f["sequence"] != 1 or f["expires"]-f["issued"] != 2:
            return export(self, suffix, received_hash)
        a, = f["path"]
        check(self.sessions[a] == f["session"] and suffix.encode() in self.core._routes,
              "wrong return")
        check(received_hash not in admitted, "repeated return")
        admitted[received_hash] = (a, self.n, f["session"], self.us())
    with patch.object(sim.Router,"rx",receive), patch.object(sim.Router,"export",forward):
        _, rows, wires = sim.simulate(mode)
    check(len(proofs)==len(affected(mode)) and admitted.keys()==proofs.keys(), "missing or extra return")
    for h, row in admitted.items():
        check(row[:3] == proofs[h][:3], "return binding")
        times.append(row[3]-proofs[h][3])
    check(all(len(wires[h])==398 and decode_ethernet(wires[h],PROFILE)[2].kind == 4
              and digest(wires[h]).hex()==h for h in admitted), "return bytes")
    for n in (1,2):
        final, = [e for e in rows[n]["events"] if e[1:4] == ["choose",3,5]]
        check(final[-2:] == [7,12], "route ranking changed")
        check(sum(e[1]=="deliver" for e in rows[n]["events"]) == 6, "delivery")
    return dict(case=mode, admitted=len(admitted), wire_bytes=sum(len(wires[h]) for h in admitted),
                maximum_us=max(times))
if __name__=="__main__":
    for case in FAIL:
        print(json.dumps(experiment(case)), flush=True)
