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

def inspect_once(n, changed):
    start = sim.Router.boot
    rebooted = set()
    def origin(self, generation):
        start(self, generation)
        if generation:
            rebooted.add(self.n)
    def policy(a,b):
        return (changed and a in rebooted) or initiates(a,b)
    base = sim.Router.rx
    failure = {}
    def inspect_rx(self,peer):
        try:
            base(self,peer)
        except (ValueError,Reject) as err:
            failure.update(receiver=self.n, peer=peer, current_peers=sorted(self.sessions),
                           expected=sorted(PEER_LINKS[self.n]), time_us=worker.clock(),
                           reason=getattr(err, "code", str(err)))
            raise
    with patch.dict(sim.FAIL,diagnostic=n), patch.object(sim.Router,'boot',origin), patch.object(sim,'initiates',policy), patch.object(sim.Router,'rx',inspect_rx):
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

for pair in [(3,42),(7,27),(3,4),(7,13),(13,19),(4,5)]:
    try:
        row=inspect_once(pair,True)
    except (Reject, ValueError, AssertionError) as err:
        row=dict(lost=pair,reason=type(err).__name__+" "+str(err)[:160])
    print(json.dumps(row),flush=True)
