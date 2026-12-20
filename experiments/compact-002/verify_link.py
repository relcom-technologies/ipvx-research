"""Offline authentication of COMPACT-002 reports and original tap bytes."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE),str(HERE.parent/"stack-006")]
from verify_duplex import review_full, need, unique, digest, records
from expand import MODES, EXTRA, canonical, check_actors

BINARY = "07fd978f7ad0eddfc0bde92b1dac92cfe54030738e6a08df8ff94526cc26e0a4"


def retry_interval(expanded, r):
    """Compare the source's timer ticks with the tap on the same link."""
    split = 196 if r["bytes"] == 8193 else 15748
    src = r["source_nft"]
    a = r["actors"][str(src)]
    origin = r["activation_ns"]//1000
    frames, stamps = records(expanded, r["data_frames"])
    sent = [sec*1000000+us-origin for f,(sec,us) in zip(frames[split:],stamps[split:],strict=True)
            if f[20]==5 and (f[11],f[5]) == (src,4)]
    need(len(sent)>=19, "guard packets")
    first, retry = sent[16:18]
    need(1000*a["guard_send_ms"]-1 <= first < 1000*a["guard_retry_ms"] <= retry+1
         and retry <= r["times"]["withdraw_us"] and first < retry,
         "captured guard timer")
    return retry-first


def review(report, boot, data=None):
    r = deepcopy(report)
    mode, size, src = r["codec"], r["bytes"], r["source_nft"]
    need(mode in MODES and size in (8193,1000000) and src in (1,2)
         and r["early"] is False and "full_frames" not in r, "link scope")
    # These are derived from the fixed schedules. The compact probe also
    # requires a context. Each encoded two-hop record saves exactly 600 bytes.
    regular = 237 if size==8193 else 31229
    encoded = {"plain":0,"compact":regular,"data":regular-3,"receipt":regular-1}[mode]
    expanded = (324068 if size==8193 else 35291658)+{"data":1146,"receipt":3400}.get(mode,0)
    count = (307 if size==8193 else 31383)+EXTRA[mode]
    need(r["data_frames"]==count and r["encoded"]==encoded and r["expanded_octets"]==expanded
         and r["ethernet_octets"]==expanded-encoded*600
         and len(bytes.fromhex(r["expanded_sha256"]))==len(bytes.fromhex(r["pcap_sha256"]))==32,
         "link totals")
    actors = r["actors"]
    tx = {n:actors[str(n)]["encoded_tx"] for n in (1,2,3,4)}
    rx = {n:actors[str(n)]["encoded_rx"] for n in (1,2,3,4)}
    need(sum(tx.values()) == sum(rx.values()) == encoded and
         all(type(v) is int and v>=0 for v in [*tx.values(),*rx.values()]), "encoding counts")
    check_actors(r,mode,tx,rx)
    full = None
    interval = None
    if data is not None:
        need(digest(data).hex()==r["pcap_sha256"], "raw digest")
        out = BytesIO()
        stats,kinds,sent,got,links,short = canonical(BytesIO(data),out,mode,size,src)
        need(all(r[k]==v for k,v in stats.items()) and r["c99_kinds"]=={str(k):v for k,v in kinds.items()}
             and r["ethernet_octets"]==sum(links.values()), "tap mismatch")
        check_actors(r,mode,sent,got)
        # Compare actual Linux counters first. The common BCP verifier
        # subsequently checks every expanded byte against the same ports.
        need(set(r["link_deltas"]) == {f"ix{a}{b}" for a,b in links}, "port set")
        for (a,b),length in links.items():
            entry = r["link_deltas"][f"ix{a}{b}"]
            need(entry[1]==length and entry[3]==links[b,a], "port octets")
            entry[1] += 600*short[a,b]
            entry[3] += 600*short[b,a]
        full = out.getvalue()
        if EXTRA[mode]:
            interval = retry_interval(full,r)
    r.update(full_frames=count, body_bytes={"full":expanded-count*14},
             ethernet_octets=expanded,pcap_sha256=r["expanded_sha256"])
    checked = review_full(r,boot,full,window=True,mode=mode,schedule="COMPACT-002",binary=BINARY)
    s = actors["4"]
    restore = actors[str(src)]["guard_ack_us"]-s["miss_us"] if EXTRA[mode] else None
    return dict(checked, codec=mode, raw_ethernet_bytes=report["ethernet_octets"],
                compact_records=encoded, cache_recovery_us=restore,
                observed_retry_interval_us=interval, actor_cpu_us=sum(a["cpu_us"] for a in actors.values()))


def verify(directory, reports_only=False):
    def read(name, limit):
        with (directory/name).open("rb") as f:
            data = f.read(limit+1)
        need(len(data) <= limit, "evidence bound")
        return data
    report = json.loads(read("report.json",65536),object_pairs_hook=unique)
    partial = reports_only and report["bytes"] == 1000000
    return review(report,read("boot.pcap",28000),None if partial else read("transfer.pcap",40000000))


if __name__ == "__main__":
    if len(sys.argv)!=2:
        sys.exit("usage: verify_link.py TRIAL_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])),indent=2))
