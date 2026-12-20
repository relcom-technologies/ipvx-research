"""Run one predeclared COMPACT-002 trial on a private STACK-007 fixture."""
from functools import partial
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stack-007")]
from window import Window, A, B, R, S, check, run
from ethernet import check_no_ip, inspect_capture
from expand import MODES, EXTRA, canonical, check_actors


class Lab(Window):
    program = HERE/"port.py"

    def __init__(self, *args, mode, source):
        super().__init__(*args)
        self.mode, self.source = mode,source
        self.frame_limit += EXTRA[mode]
        self.repair_duplicates = int(mode == "receipt")

    def activation(self):
        return dict(super().activation(), codec=self.mode)

    def exercise_live(self, src, fault, early):
        self.report = super().exercise_live(src,fault,early)
        return self.report

    def verify(self, path):
        check(not self.fault, "relay exit")
        check_no_ip()
        self.sink.flush()
        target = path.with_name("expanded.pcap")
        with path.open("rb") as source, target.open("xb") as output:
            info,kinds,tx,rx,links,_ = canonical(source,output,self.mode,self.object_size,self.source)
        check_actors(json.loads(json.dumps(self.report)), self.mode, tx, rx)
        parsed,size = inspect_capture(target)
        check(kinds == parsed and size == info["expanded_octets"] and links == self.octets, "C or link mismatch")
        return dict(self.verified_counters(path,parsed,sum(links.values())), **info)


if __name__ == "__main__":
    check(len(sys.argv)==6 and sys.argv[1] in ("A","B") and sys.argv[2] in ("R","S")
          and sys.argv[4] in MODES and sys.argv[5] in ("8193","1000000"), "parameters")
    src,mode = A if sys.argv[1]=="A" else B,sys.argv[4]
    lab = partial(Lab,mode=mode,source=src)
    result = run(src,R if sys.argv[2]=="R" else S,sys.argv[3],False,int(sys.argv[5]),lab,"COMPACT-002")
    result.update(data_frames=result.pop("full_frames"),codec=mode)
    print(json.dumps(result, indent=2))
