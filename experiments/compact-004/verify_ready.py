"""Audit COMPACT-004 on captured bytes. Never open a socket."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)] + [str(HERE.parent/x) for x in ("stack-006","compact-002","compact-003")]
from verify_duplex import review_full, need, unique, digest, records
from expand import canonical
from observe_ready import Audit, activated, check_scope

BINARY = "36daac86fd0a3b55a9fe4c74f4150265e4c4fe45d45223e18f37e4ce10a7f36a"
LEGACY = "07fd978f7ad0eddfc0bde92b1dac92cfe54030738e6a08df8ff94526cc26e0a4"


def scenarios():
    for src, relay, fault in (("a","r","carrier"), ("b","s","silent")):
        for i in range(16):
            yield f"{src}-{relay}-{fault}-{i:04b}-none-8193"
        for mask in ("1111","1110" if src=="a" else "1101"):
            yield f"{src}-{relay}-{fault}-{mask}-none-1000000"
    for prefix in ("a-s-silent", "b-r-carrier"):
        for fault in ("ignore","alter"):
            yield f"{prefix}-1111-{fault}-8193"


def review(report, boot, control, data=None):
    r = deepcopy(report)
    src, mask, fault, size = r["source_nft"],r["support"],r["injection"],r["bytes"]
    check_scope(mask,fault)
    need(r["early"] is False and size in (8193,1000000) and src in (1,2)
         and r["legacy_sha256"]==LEGACY and "full_frames" not in r, "scope")
    count,plain = (307,324068) if size==8193 else (31383,35291658)
    expected = sum(n*activated(mask,i) for i,n in enumerate((3,3,2,4),1))
    ready = 146*expected
    encoded = r["encoded"]
    need(type(encoded) is int and 0<=encoded<count and r["data_frames"]==count
         and r["ready_frames"]==expected and r["ready_octets"]==ready
         and r["expanded_octets"]==plain and r["ethernet_octets"]==plain-600*encoded+ready
         and digest(control).hex()==r["ready_sha256"], "count or total")
    for h in ("expanded_sha256","pcap_sha256"):
        need(len(bytes.fromhex(r[h]))==32,"capture hash")
    ready_frames,stamps = records(control, expected)
    origin = r["activation_ns"]//1000
    need(all(len(w)==146 and 0<=sec*1000000+us-origin<=r["times"]["withdraw_us"]+1
             for w,(sec,us) in zip(ready_frames,stamps,strict=True)), "control capture timing")
    full = None
    if data is not None:
        need(digest(data).hex()==r["pcap_sha256"], "data capture")
        audit = Audit(src,mask,fault)
        out = BytesIO()
        stats,kinds,tx,rx,links,short = canonical(BytesIO(data),out,"compact",size,src,observe=audit.observe)
        keys = r["test_trust"]["initial"]["registry"]["registrations"]
        meta, side = audit.verify(r["actors"],keys,control,tx,rx)
        need(all(r[k]==v for k,v in {**stats,**meta}.items()) and
             r["c99_kinds"]=={str(k):v for k,v in kinds.items()}, "tap mismatch")
        need(set(r["link_deltas"])=={f"ix{a}{b}" for a,b in links}, "port set")
        for (a,b),length in links.items():
            entry = r["link_deltas"][f"ix{a}{b}"]
            need(len(entry)==6 and all(type(n) is int and n>=0 for n in entry)
                 and entry[1]==length+146*side[a,b] and entry[3]==links[b,a]+146*side[b,a],
                 "device bytes")
            # Remove the separately verified READY traffic and expand data
            # back to BCP lengths. The original reviewer checks every
            # adjusted counter, signature, timer and endpoint binding.
            for off,link in ((0,(a,b)),(2,(b,a))):
                entry[off] -= side[link]
                entry[off+1] += 600*short[link]-146*side[link]
        full = out.getvalue()
    else:
        need(size==1000000,"full short capture required")
    r.update(full_frames=count,body_bytes={"full":plain-count*14},
             ethernet_octets=plain,pcap_sha256=r["expanded_sha256"])
    result = review_full(r,boot,full,window=True,mode=None,schedule="COMPACT-004",binary=BINARY)
    return dict(result, readiness_verified=full is not None, support=mask, injection=fault,
                raw_ethernet_bytes=report["ethernet_octets"], full_ethernet_bytes=plain,
                compact_records=encoded, ready_frames=expected, ready_bytes=ready)


def verify(directory, reports_only=False):
    def read(name, limit):
        with (directory/name).open("rb") as f:
            data = f.read(limit+1)
        need(len(data)<=limit, "evidence bound")
        return data
    report = json.loads(read("report.json",65536),object_pairs_hook=unique)
    src = "ab"[report["source_nft"]-1]
    go = "r" if report["languages"]["3"]=="go" else "s"
    label = "-".join((src,go,report["fault"],report["support"],report["injection"],str(report["bytes"])))
    need(label in set(scenarios()) and directory.name==label, "wrong scenario")
    partial = reports_only and report["bytes"]==1000000
    return review(report,read("boot.pcap",28000),read("ready.pcap",2048),
                  None if partial else read("transfer.pcap",40000000))


if __name__ == "__main__":
    if len(sys.argv)!=2:
        sys.exit("usage: verify_ready.py TRIAL_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])),indent=2))
