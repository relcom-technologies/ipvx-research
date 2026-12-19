"""Run one predeclared COMPACT-004 trial inside the isolated STACK-007 fixture."""
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import socket
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)] + [str(HERE.parent/x) for x in ("stack-007","compact-002","compact-003")]
from window import Window, A, B, R, S, check, run
from ethernet import check_no_ip, inspect_capture
from links import PAIRS, name
from expand import canonical
from observe_ready import Audit, TYPE, HEADER, check_scope, activated, envelope


def bound(stack, a, b):
    sock = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(TYPE)))
    sock.bind((name(a,b), TYPE))
    sock.setblocking(False)
    return sock


class Lab(Window):
    def __init__(self, data, boot, stack, relay, size, *, mask, fault, src):
        super().__init__(data, boot, stack, relay, size)
        check_scope(mask,fault)
        self.mask, self.injection, self.src = mask, fault, src
        self.side = {pair:bound(stack,*pair) for pair in PAIRS}
        self.ready = bytearray(HEADER)
        self.ready_path = data.with_name("ready.pcap")

    def command(self, n):
        base = [sys.executable, "-I", "-B"]
        go = self.roles[str(n)]=="go"
        if not activated(self.mask,n):
            program = HERE/"legacy.py" if go else HERE.parent/"stack-007"/"window_peer.py"
            return [*base, str(program), str(n)]
        program = HERE.parent/"stack-005"/"launch.py" if go else HERE/"participant.py"
        fault = self.injection if ((self.injection=="ignore" and n==self.src)
                                   or (self.injection=="alter" and n in (R,S))) else "none"
        return [*base, str(program), str(n), fault]

    def extra_args(self, n, stack):
        fds = super().extra_args(n, stack)
        if activated(self.mask,n):
            for peer in sorted(b for a,b in PAIRS if a==n):
                fds.append(bound(stack,n,peer).fileno())
        return fds

    def drain_ready(self, via):
        for (dst,src),sock in self.side.items():
            if via not in (dst,src):
                continue
            while True:
                try:
                    raw,where = sock.recvfrom(147)
                except BlockingIOError:
                    break
                check(where[:3]==(name(dst,src),TYPE,0) and len(raw)==146
                      and raw[:14]==envelope(src,dst) and len(self.ready)<24+162*12, "READY tap")
                self.ready.extend(pack("<IIII", *self.capture_time(), 146, 146)+raw)

    def wait(self, n, stage):
        result = super().wait(n,stage)
        if n==R and stage=="result":
            self.drain_ready(R)
        if stage in ("resumed","held"):
            self.drain_ready(S)
        return result

    def exercise_live(self, src, fault, early):
        self.report = super().exercise_live(src,fault,early)
        return self.report

    def verify(self, path):
        check_no_ip()
        self.sink.flush()
        target = path.with_name("expanded.pcap")
        audit = Audit(self.src,self.mask,self.injection)
        with path.open("rb") as source, target.open("xb") as output:
            info,kinds,tx,rx,links,_ = canonical(source,output,"compact",self.object_size,self.src,
                                                  observe=audit.observe)
        parsed,size = inspect_capture(target)
        check(kinds==parsed and size==info["expanded_octets"] and links==self.octets, "C decoder or tap")
        actors = json.loads(json.dumps(self.report["actors"]))
        keys = self.trust["initial"]["registry"]["registrations"]
        meta, side = audit.verify(actors,keys,bytes(self.ready),tx,rx)
        with self.ready_path.open("xb") as f:
            f.write(self.ready)
        for link,count in side.items():
            self.frames[link] += count
            self.octets[link] += count*146
        result = self.verified_counters(path,parsed,sum(self.octets.values()))
        legacy = Path("/usr/local/bin/legacy")
        return dict(result, **info, **meta, support=self.mask, injection=self.injection,
                    legacy_sha256=sha256(legacy.read_bytes()).hexdigest())


if __name__ == "__main__":
    check(len(sys.argv)==7 and sys.argv[1] in ("A","B") and sys.argv[2] in ("R","S")
          and sys.argv[6] in ("8193","1000000"), "parameters")
    src = A if sys.argv[1]=="A" else B
    lab = partial(Lab,mask=sys.argv[4],fault=sys.argv[5],src=src)
    result = run(src,R if sys.argv[2]=="R" else S,sys.argv[3],False,int(sys.argv[6]),lab,"COMPACT-004")
    result["data_frames"] = result.pop("full_frames")
    print(json.dumps(result, indent=2))
