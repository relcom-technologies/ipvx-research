"""Instrumentation only for disposable test archives. No real links."""
import os
import sys


def install():
    if "IX_TRIAL" not in os.environ or len(sys.argv) != 3 or sys.argv[1] != "_actor":
        return
    from local_service import Endpoint, Port, IDS
    from ipc_api import check, sha
    from bcp.wire import decode_ethernet
    from profile_node import Persistent
    import select_path

    case = os.environ["IX_TRIAL"]
    target = os.environ["IX_MESSAGE"]
    remaining = {"R":1, "S":0}
    if case in ("clean","after_restart"):
        remaining = {"R":0,"S":0}
    if case in ("two","three"):
        remaining = {"R":1+int(case=="three"),"S":1}

    transmit, note = Endpoint.transmit, Port.note
    step, offer = Persistent.step, Persistent.offer
    accept, completed = Persistent.data, Persistent.receipt
    eligible = []
    admitted = select_path.admitted

    def observe(*args, **kwargs):
        eligible.clear()
        for p in admitted(*args,**kwargs):
            eligible.append([p.cost,p.hops,list(p.nodes),[[k.hex(),v] for k,v in p.edges],sha(p.session)])
            yield p

    def watch(self,direction,raw):
        note(self,direction,raw)
        entry = self.node.observed[-1]
        f = decode_ethernet(raw,self.node.profile)[2].fields
        if entry["kind"] >= 4:
            entry.update(sequence=f["sequence"],session=sha(f["session"]))
        if entry["kind"] == 4:
            entry.update(nonce=f["nonce"].hex(),issued=f["issued"],expires=f["expires"],
                         path=list(f["path"]),edges=[[k.hex(),v] for k,v in f["edges"]])
        if entry["kind"] >= 5:
            entry.update(request=f["request_hash"].hex(),encryption=sha(f["enc"]),
                         signature=sha(f["source_signature"]),grant=f["version"],
                         path=list(f["path"]),edges=[[k.hex(),v] for k,v in f["edges"]])
            if entry["kind"] == 5 and direction == "tx" and self.node.role == "A":
                if case == "baseline":
                    entry["eligible"] = sorted(eligible)
                if entry["message"] == target and not hasattr(self.node,"trial_first"):
                    self.node.trial_first = self.node.ms

    def withhold(self, peer, frame):
        if self.role in "RS" and frame.kind == 6 and peer == IDS["A"] and remaining[self.role]:
            f = frame.fields
            if f["message"].hex() == target:
                rx = self.observed[-1]
                check(f["path"] == (2,self.nft,1) and rx["decision"] == "FORWARD"
                      and rx["direction"] == "rx" and rx["peer"] == "B"
                      and rx["packet"] == f["packet"].hex(), "fixture forward")
                remaining[self.role] -= 1
                rx["withheld"] = True
                return
        transmit(self,peer,frame)

    def delivered(self, decision, via):
        index = len(self.node.observed)-1
        before = len(self.sink._data) if self.sink else 0
        accept(self,decision,via)
        self.node.observed[index].update(before=before,stored=len(self.sink._data))

    def credit(self, decision):
        index = len(self.node.observed)-1
        completed(self,decision)
        self.node.observed[index]["confirmed"] = self.tx.base

    def test_policy(self):
        step(self)
        n = self.node
        if n.role != "A" or not hasattr(n,"trial_first"):
            return
        since = n.ms-n.trial_first
        if since >= 1000 and not hasattr(n,"trial_applied"):
            n.trial_applied = True
            if case == "withdraw":
                n.fixture.withdraw()
            elif case == "cap":
                self.max_cost = 2
            elif case == "blocked":
                self.max_cost = 0
            elif case == "suspend":
                self.mode = "unavailable"
        if case == "suspend" and since >= 6800:
            self.mode = "fresh"

    def announce(self):
        # Only silence subsequent exports in the expiry control. The original
        # route, its signature and the core's monotonic clock are untouched.
        if case == "expired" and self.node.role == "B" and getattr(self,"offered",False):
            return
        offer(self)
        self.offered = True

    if case == "baseline":
        select_path.admitted = observe
    Port.note = watch
    Endpoint.transmit = withhold
    Persistent.step = test_policy
    Persistent.offer = announce
    Persistent.data = delivered
    Persistent.receipt = credit
