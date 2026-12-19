"""Offline BCP control trace replay. Public identities only, no signature verification."""
from pathlib import Path
from hashlib import sha256
from collections import defaultdict, Counter
import json
import struct

base = Path(__file__).resolve().parent
kit = base / "exercise"
digest = lambda data: sha256(data).hexdigest()
number = lambda data: int.from_bytes(data, "big")
read = lambda name: json.loads((kit/name).read_bytes())
for line in (kit/"SHA256SUMS.txt").read_text().splitlines():
    expected, filename = line.split()
    assert (kit/filename).resolve().is_relative_to(kit)
    assert digest((kit/filename).read_bytes()) == expected

reg = read("registry.json")
answer = read("answer-template.json")
mac = {x["nft"]: bytes.fromhex(x["mac"]) for x in reg["interfaces"]}
nodes = {x["nft"]: x for x in reg["nodes"]}
edges = {(x["source"], x["destination"]): x for x in reg["edges"]}
peers = {a: {v for u,v in edges if u == a} for a in nodes}
conns = {(x["source"], x["destination"]): x for x in reg["connections"]}
clock = lambda t: reg["utc"] + t//1000000
link = lambda a,b: tuple(sorted((a,b)))

def allowed(x):
    return (x["status"] == 1 and x["traffic_mask"] & 1 and x["max_ciphertext"] >= 224
            and all(x[k+"_epoch"] == nodes[x[k]]["epoch"] for k in ("source","destination")))

def cost(path):
    conn = conns.get((path[0],path[-1]))
    if (not conn or not allowed(conn) or len(path)-1 > conn["max_hops"]
            or 700 + 72*len(path) + 224 > 1500 or len(path) != len(set(path))):
        return None
    for i,n in enumerate(path):
        bit = 1 if i in (0,len(path)-1) else 2
        if nodes[n]["status"] != 1 or not nodes[n]["roles"] & bit:
            return None
    total = 0
    for pair in zip(path,path[1:]):
        edge = edges.get(pair)
        if not edge or not allowed(edge) or edge["rule"] not in conn["allowed_edges"]:
            return None
        total += edge["cost"]
    return total

def run(result):
    case = result["case"]
    idx = read(case+"/index.json")
    cap = (kit/case/"control.pcap").read_bytes()
    assert digest(cap) == idx["capture_sha256"]
    assert len(idx["roster"]) == len(nodes)
    for n,(ed,x) in enumerate(idx["roster"],1):
        assert len(bytes.fromhex(ed)) == len(bytes.fromhex(x)) == 32
        nodes[n].update(ed=ed,x=x)
    windows = {int(n): w for n,w in idx["windows"].items()}
    def gen(n,t):
        return next((i for i,(l,r) in enumerate(windows[n]) if l <= t < r),None)
    events = []
    pos = 24
    for i,(a,b,tx,rx) in enumerate(idx["frames"]):
        sec,us,size,full = struct.unpack_from("<IIII",cap,pos)
        assert sec == clock(rx) and us == rx%1000000 and size == full
        frame = cap[pos+16:pos+16+size]
        pos += 16+size
        kind = frame[20]
        assert frame[:6] == (b"\xff"*6 if kind == 1 else mac[b])
        assert frame[6:12] == mac[a] and b in peers[a]
        assert frame[12:20] == b"\x88\xb5BCP0\x00\x02" and frame[26:58].hex() == reg["profile"]
        assert size == 14 + number(frame[22:24])
        for phase,t in enumerate((tx,rx)):
            events.append((t,phase,i,a,b,tx,rx,kind,frame[58:],digest(frame)))
    assert pos == len(cap)
    for i,row in enumerate(answer["decisions"]):
        if row["case"] == case:
            events.append((row["at_us"],2,i))

    first, last, accepted, challenges, responses = {}, {}, {}, {}, set()
    sessions, waiting, setup, final, returns = {}, {}, {}, {}, {}
    seen = set()
    ads = defaultdict(list)
    counts = Counter()
    for t,phase,i,*fields in sorted(events):
        if phase == 2:
            row = answer["decisions"][i]
            src = row["source"]
            g = gen(src,t)
            choices = {}
            for rx,issued,expires,sid,path in ads[src,g]:
                if (path[-1] == 3-src and rx <= t <= rx+5000000 and issued <= clock(t) <= expires
                        and sessions.get((src,g,path[1])) == sid):
                    price = cost(path)
                    if price is not None:
                        choices[path] = price
            best = min(choices,key=lambda p:(choices[p],len(p),p),default=())
            row.update(path=list(best),count=len(choices),cost=choices.get(best,0))
            continue
        a,b,tx,rx,k,d,h = fields
        ga,gb = gen(a,tx),gen(b,rx)
        assert ga is not None
        local,remote = (a,ga,b),(b,gb,a)
        pair = link(a,b)
        if k in (2,3):
            sid = d[248:280]
            init,resp = (a,b) if k == 3 else (b,a)
            assert (number(d[:32]),number(d[32:64])) == (init,resp)
            assert d[144:156] == mac[init]+mac[resp]
            assert struct.unpack_from(">QQ",d,64) == (nodes[init]["epoch"],nodes[resp]["epoch"])
        if k == 4:
            sid = d[:32]
            issued,expires,p = struct.unpack_from(">QQB",d,152)
            direct = expires-issued == 2
            seq = number(d[32:40])
        if phase == 0:
            if k == 1:
                assert number(d[:32]) == a and number(d[32:40]) == nodes[a]["epoch"] and d[154:160] == mac[a]
                counts["retries"] += local in first
                first.setdefault(local,(tx,rx))
            elif k == 2:
                assert accepted[local] == d[80:112]
                challenges[local] = d[:280]
            elif k == 3:
                assert (local,d[:280]) in responses
                sessions[local] = sid
                if ga:
                    waiting[local] = sid
            elif k == 4:
                assert sessions[local] == sid
                if direct:
                    assert p == seq == 1
                    counts["direct_returns"] += 1
            continue
        if h in idx["loss"]:
            counts["losses"] += 1
            continue
        if gb is None:
            counts["preboot_drops"] += k == 1 and t < windows[b][0][0]
            counts["outage_drops"] += k == 4 and len(windows[b]) == 2 and windows[b][0][1] <= t < windows[b][1][0]
            continue
        if k == 1:
            if t-last.get((b,gb),-1000000) < 1000000:
                counts["rate_rejections"] += 1
            else:
                last[b,gb] = t
                accepted[remote] = d[40:72]
        elif k == 2:
            responses.add((remote,d[:280]))
        elif k == 3:
            assert challenges[remote] == d[:280]
            sessions[remote] = sid
            setup.setdefault(pair,t)
            final[pair] = sid
            counts["sessions"] += 1
        elif k == 4:
            if sessions.get(remote) != sid:
                counts["stale_rejections"] += bool(gb)
                continue
            assert seq > 0 and (sid,a,seq) not in seen
            seen.add((sid,a,seq))
            assert issued <= clock(t) <= expires
            entries = [d[172+j*40:212+j*40] for j in range(2*p-1)]
            suffix = tuple(number(x[:32]) for x in entries[:p])
            assert suffix[0] == a and b not in suffix and len(set(suffix)) == p
            for n,x in zip(suffix,entries):
                assert number(x[32:]) == nodes[n]["epoch"] and nodes[n]["status"] == 1
            for u,v,x in zip(suffix,suffix[1:],entries[p:]):
                e = edges[u,v]
                assert x[:32].hex() == e["rule"] and number(x[32:]) == e["version"] and allowed(e)
            if waiting.get(remote) == sid:
                del waiting[remote]
                returns[sid] = t
                counts["ordinary_returns"] += not direct
            if not direct:
                if gb and any((b,gb,n) not in sessions or (b,gb,n) in waiting for n in peers[b]):
                    counts["held"] += 1
                ads[b,gb].append((t,issued,expires,sid,(b,)+suffix))

    assert counts["losses"] == len(idx["loss"])
    assert set(setup) == {link(*e) for e in edges}
    for a,b in setup:
        if (a,1,b) in first and (b,1,a) in first:
            x,y = first[a,1,b], first[b,1,a]
            counts["crossings"] += max(x[0],y[0]) <= min(x[1],y[1])
    counts["setup_us"] = max(setup.values())
    counts["reconnect_us"] = [max(returns[final[link(n,v)]] for v in peers[n])-w[1][0]
                              for n,w in sorted(windows.items()) if len(w)>1]
    result.update({k:counts[k] for k in result if k != "case"})
    print(result)

for result in answer["links"]:
    run(result)
payload = (json.dumps(answer,sort_keys=True,separators=(",",":"))+"\n").encode()
(base/"answer.json").write_bytes(payload)
print("participant",digest(Path(__file__).read_bytes()),"answer",digest(payload))
print([(r["case"],r["source"],r["count"],r["cost"],r["path"]) for r in answer["decisions"]])
