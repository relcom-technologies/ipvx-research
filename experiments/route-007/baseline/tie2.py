"""In-memory diagnostic only. No timing claims or access to a network."""
from pathlib import Path
import sys
import json
from unittest.mock import patch
sys.path.insert(0,str(Path.cwd()/"experiments/route-006"))
import test_six_nodes as sim
from profile6 import PEER_LINKS, initiates
from bcp.wire import Reject
import worker

def inspect_once(n, changed, strict):
    start = sim.Router.boot
    rebooted = set()
    def origin(self, generation):
        start(self, generation)
        if generation:
            rebooted.add(self.n)
    def policy(a,b):
        return (changed and a in rebooted) or initiates(a,b)
    original_tx = sim.Router.tx
    original_export = sim.Router.export
    def resolve(self,peer,frame):
        # Both signed HELLOs can arrive before either CONFIRM. Only the
        # lower-priority initiator should reply to the peer's HELLO.
        if (self.n in rebooted and peer not in self.sessions and frame.kind==2 and
            initiates(self.n,peer)):
            return
        return original_tx(self,peer,frame)
    def export(self, suffix=None, received_hash=None):
        # Do not export from a node while any session is missing.
        if set(self.sessions)!=set(self.ports) and suffix is not None:
            return
        return original_export(self,suffix,received_hash)
    base = sim.Router.rx
    failure = {}
    def inspect_rx(self,peer):
        try:
            base(self,peer)
        except (ValueError,Reject) as err:
            if (not strict and isinstance(err,Reject) and err.code=="AUTH_FAILED" and
                peer not in self.sessions and self.log['events'][-1][1]=="rx"):
                # The core has rejected this input. It cannot reach the cache.
                return
            failure.update(receiver=self.n, peer=peer, current_peers=sorted(self.sessions),
                           expected=sorted(PEER_LINKS[self.n]), time_us=worker.clock(),
                           reason=getattr(err, "code", str(err)))
            raise
    with patch.dict(sim.FAIL,diagnostic=n), patch.object(sim.Router,'boot',origin), patch.object(sim,'initiates',policy), patch.object(sim.Router,'rx',inspect_rx), patch.object(sim.Router,'tx',resolve), patch.object(sim.Router,'export',export):
        assert sim.Router.tx is resolve and sim.Router.export is export
        try:
            _,rows,_=sim.simulate("diagnostic")
        except (Reject, ValueError):
            if not failure:
                raise
            return dict(lost=n,**failure)
    latest=[]
    for src in (1,2):
        picked, = [e for e in rows[src]["events"] if e[1]=="choose" and e[2:4]==[3,5]]
        assert picked[-1]==12 and picked[-2]==7
        assert {(e[2],e[3]) for e in rows[src]["events"] if e[1]=='deliver' and e[2]==3}=={(3,5),(3,6)}
        latest.append(picked[4])
    return dict(lost=n, final_pick=latest)


from topology import LINKS
pairs=[p for p in LINKS if min(p)>2]+[(3,42),(7,27),(4,5),(5,6),(19,20),(9,10)]
for pair in pairs:
    try:
        row=inspect_once(pair,True,False)
    except (Reject, ValueError, AssertionError) as err:
        row=dict(lost=pair,reason=type(err).__name__+" "+str(err)[:160])
    print(json.dumps(row),flush=True)
