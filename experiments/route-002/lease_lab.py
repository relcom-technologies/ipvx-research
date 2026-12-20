"""Private ROUTE-002 lab controller, stopped automatically after one transfer."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-004"))
from autonomous import Fixture, Ed25519PrivateKey, boot_links, isolated_links
from links import check
from link_record import encode
from network import R, S, PEERS, EPOCH, PROFILE, START, registry, issue

FRAMES = {"renew":312, "expire":164, "withdraw":156}


class Routes(Fixture):
    program = HERE/"endpoint.py"
    frame_limit = 312
    deadline_us = 11000000

    def transfer(self, src, mode):
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        trust = [k.public_key().public_bytes_raw().hex() for k in keys]
        rows = [self.ask(n,"public") for n in PEERS]
        first, head = issue(keys,registry(rows),1,EPOCH,START)
        for n in PEERS:
            ready = self.ask(n,"install",bundle=first,keys=trust)
            check(ready["height"] == 1 and ready["digest"] == head.hex(), "registration")
        self.connect()
        checksum = self.ask(src,"start",size=8193)
        check(self.counts["full"] == 20, "setup")
        renew = mode != "expire"
        self.reverse = {sock: pair for pair,sock in self.taps.items()}
        self.origin = time.monotonic_ns()
        for n in (R, S, 3-src, src):
            pipe = self.processes[n].stdin
            pipe.write(json.dumps(dict(op="go",ms=0,origin=self.origin,source=src,renew=renew)).encode()+b"\n")
            pipe.close()

        self.wait(R,"queued")
        self.boundary(156 if renew else 140)
        revoked = [src,3-src] if mode == "withdraw" else None
        update, last = issue(keys,registry(rows,revoked),2,EPOCH+self.elapsed()//1000000,head)
        self.trust["next"] = update
        for n in (S,3-src,src,R):
            self.observe(n,encode(n,update))
            check(self.wait(n,"applied")["digest"] == last.hex(), "state mismatch")
        actors = {n:self.wait(n,"result") for n in PEERS}
        self.boundary(FRAMES[mode])
        a,b,r = actors[src],actors[3-src],actors[R]
        check(a["outstanding_at_update"] == 8 and
              r["queued_us"] <= a["applied_us"] <= r["applied_us"] <= r["processed_us"] and
              0 <= r["processed_us"]-r["queued_us"] < 1000000, "window timing")
        delivered = {"renew":65,"expire":36,"withdraw":28}[mode]
        check(a["counts"]["RECEIPT"] == b["counts"]["NEW"] == delivered and
              r["counts"]["FORWARD"] == 2*delivered, "delivery accounting")
        if revoked:
            check(r["counts"]["POLICY_DENIED"] == 8, "window forwarded")
        if mode != "renew":
            check(a["refusal"] == "NO_AUTHORIZED_ROUTE", "missing denial")
        return dict(scope="isolated Ethernet, timed origins, synthetic state", mode=mode,
                    source_nft=src, source_sha256=checksum, bytes=8193, profile=PROFILE.hex(),
                    full_frames=self.counts["full"], body_bytes=dict(self.sizes), actors=actors,
                    live_finality=False, independent_operators=False)


def run(src, mode):
    boot, data = Path("/tmp/boot.pcap"), Path("/tmp/transfer.pcap")
    with isolated_links(), boot_links(), ExitStack() as stack, Routes(data,boot,stack) as lab:
        report = lab.transfer(src,mode)
        report.update(lab.verify(data))
        report["bootstrap"] = lab.check_boot(boot,expected=16)
    return dict(report, links_removed=True)


if __name__ == "__main__":
    check(len(sys.argv)==3 and sys.argv[1] in ("A","B") and sys.argv[2] in FRAMES, "parameters")
    print(json.dumps(run(1 if sys.argv[1]=="A" else 2, sys.argv[2]), indent=2))
