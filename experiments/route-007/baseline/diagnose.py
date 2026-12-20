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

def inspect_once(n):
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
    with patch.dict(sim.FAIL,diagnostic=(n,)), patch.object(sim.Router,"rx",inspect_rx):
        try:
            _,rows,_=sim.simulate("diagnostic")
        except (Reject, ValueError):
            if not failure:
                raise
            return dict(lost=n,**failure)
    return dict(lost=n, final_pick=[e[4] for e in rows[1]["events"] if e[1]=="choose" and e[2:4]==[3,5]])
for n in (3,7):
    print(json.dumps(inspect_once(n)))
