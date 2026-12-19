"""Offline routing exercise. Uses public link transcripts without signature verification."""
from pathlib import Path
from hashlib import sha256
from collections import Counter
import json
import struct

root = Path(__file__).parent / "exercise"
inventory = {}
for line in (root/"SHA256SUMS.txt").read_text().splitlines():
    digest, filename = line.split()
    inventory[filename] = digest
expected = {"START.md", "registry.json", "wire-format.json", "answer-template.json"}
expected.update(f"{case}/{f}" for case in "ABCD" for f in ("index.json", "control.pcap"))
assert expected == set(inventory)
for filename in expected:
    assert sha256((root/filename).read_bytes()).hexdigest() == inventory[filename]
reg = json.loads((root/"registry.json").read_bytes())
answer = json.loads((root/"answer-template.json").read_bytes())
mac = {x["nft"]: bytes.fromhex(x["mac"]) for x in reg["interfaces"]}
edges = {(e["source"], e["destination"]): e for e in reg["edges"]}
connections = {(c["source"], c["destination"]): c for c in reg["connections"]}
degree = Counter(i for i,j in edges)
profile = bytes.fromhex(reg["profile"])


def utc(t):
    return reg["utc"] + t//1000000


def uint(b):
    return int.from_bytes(b, "big")


def records(idx, buf):
    assert sha256(buf).hexdigest() == idx["capture_sha256"]
    assert buf[:4] == bytes.fromhex("d4c3b2a1") and struct.unpack_from("<I",buf,20)[0] == 1
    pos = 24
    prev = -1
    for a,b,tx,rx in idx["frames"]:
        sec,us,n,total = struct.unpack_from("<IIII",buf,pos)
        assert prev <= rx and tx <= rx and (sec,us) == (utc(rx),rx%1000000)
        prev = rx
        pos += 16
        frame = buf[pos:pos+n]
        pos += n
        k = frame[20]
        assert total == n == len(frame) == uint(frame[22:24])+14
        assert frame[12:20] == b"\x88\xb5BCP0\x00\x02" and frame[26:58] == profile
        assert (a,b) in edges and frame[6:12] == mac[a] and k in range(1,5)
        assert frame[:6] == (b"\xff"*6 if k == 1 else mac[b])
        yield a,b,tx,rx,k,frame[58:]
    assert pos == len(buf)


def predict(summary):
    case = summary["case"]
    idx = json.loads((root/case/"index.json").read_bytes())
    nodes = {n["nft"]: n.copy() for n in reg["nodes"]}
    assert len(idx["roster"]) == len(nodes)
    for i,keys in enumerate(idx["roster"],1):
        ed,x = map(bytes.fromhex, keys)
        assert len(ed) == len(x) == 32
        nodes[i].update(ed25519=ed,x25519=x)
    windows = {int(i):w for i,w in idx["windows"].items()}

    def generation(i,t):
        return next((g for g,(s,e) in enumerate(windows[i]) if s<=t<e),None)

    def valid(rule):
        return (rule["status"]==1 and rule["traffic_mask"] & 1 and
                rule["max_ciphertext"]>=224 and
                all(rule[side+"_epoch"]==nodes[rule[side]]["epoch"]
                    for side in ("source","destination")))

    hellos, challenges, last, sessions, initial, final = {}, {}, {}, {}, {}, {}
    attempted = set()
    routes = []
    stats = dict.fromkeys(("retries","preboot_drops","rate_rejections","sessions","outage_drops"),0)
    for a,b,tx,rx,k,body in records(idx,(root/case/"control.pcap").read_bytes()):
        ga,gb = generation(a,tx), generation(b,rx)
        assert ga is not None
        if k==1:
            assert (-degree[a],a)<(-degree[b],b)
            assert uint(body[:32])==a and uint(body[32:40])==nodes[a]["epoch"]
            assert body[154:160]==mac[a] and body[152]==nodes[a]["roles"]
            stats["retries"] += (a,b,ga) in attempted
            attempted.add((a,b,ga))
            if rx<windows[b][0][0]:
                stats["preboot_drops"]+=1
                continue
            assert gb is not None
            if rx-last.get((b,gb),-1000000)<1000000:
                stats["rate_rejections"]+=1
                continue
            last[b,gb]=rx
            hellos[a,b]=body[40:72]
        elif k in (2,3):
            i,j = (b,a) if k==2 else (a,b)
            assert gb is not None and (uint(body[:32]),uint(body[32:64]))==(i,j)
            assert (uint(body[64:72]),uint(body[72:80]))==(nodes[i]["epoch"],nodes[j]["epoch"])
            assert body[144:156]==mac[i]+mac[j] and body[80:112]==hellos[i,j]
            sid = body[248:280]
            assert sid == sha256(b"IPvX-BCP/0.2/session\0"+profile+body[:248]).digest()
            if k==2:
                challenges[i,j]=body[:280]
                continue
            assert challenges.pop((i,j))==body[:280]
            del hellos[i,j]
            stats["sessions"]+=1
            initial.setdefault((i,j),rx)
            final[i]=final[j]=rx
            expires=uint(body[240:248])
            sessions[a,b]=sid,gb,expires
            sessions[b,a]=sid,ga,expires
        elif gb is None:
            assert windows[b][0][1]<=rx<windows[b][1][0]
            stats["outage_drops"]+=1
        else:
            sid,g,expires=sessions[a,b]
            assert (sid,g)==(body[:32],gb) and utc(rx)<=expires
            if b not in (1,2):
                continue
            p=body[168]
            assert 1<=p<=8 and len(body)+44==240+144*p
            entries=[body[t:t+40] for t in range(172,172+40*(2*p-1),40)]
            path=(b,)+tuple(uint(e[:32]) for e in entries[:p])
            if path[1]!=a or path[-1]!=3-b or len(set(path))!=len(path):
                continue
            conn=connections[b,3-b]
            if not valid(conn) or p>min(7,conn["max_hops"]):
                continue
            if any(nodes[i]["status"]!=1 for i in path):
                continue
            if any(nodes[i]["epoch"]!=uint(e[32:]) for i,e in zip(path[1:],entries[:p])):
                continue
            links=[edges[i,j] for i,j in zip(path,path[1:])]
            if any(not valid(e) or e["rule"] not in conn["allowed_edges"] for e in links):
                continue
            if any(e["rule"]!=raw[:32].hex() or e["version"]!=uint(raw[32:])
                   for e,raw in zip(links[1:],entries[p:])):
                continue
            issued,end = struct.unpack_from(">QQ",body,152)
            routes.append((rx,gb,issued,end,path,sum(e["cost"] for e in links)))
    assert not challenges and not hellos and len(initial)*2==len(edges)
    summary.update(stats, setup_us=max(initial.values()),
                   reconnect_us=[final[i]-w[1][0] for i,w in sorted(windows.items()) if len(w)>1])
    print(summary)
    for row in answer["decisions"]:
        if row["case"]!=case:
            continue
        t,s=row["at_us"],row["source"]
        eligible={path:cost for rx,g,start,end,path,cost in routes
                  if path[0]==s and generation(s,t)==g and rx<=t<=rx+5000000 and start<=utc(t)<=end}
        best=min(eligible,key=lambda p:(eligible[p],len(p),p),default=())
        row.update(count=len(eligible),cost=eligible.get(best,0),path=list(best))
        print(s,t,len(eligible),best,row["cost"])


for summary in answer["links"]:
    predict(summary)
data = (json.dumps(answer,indent=2)+"\n").encode()
with (root.parent/"answer.json").open("xb") as f:
    f.write(data)
print("answer SHA256",sha256(data).hexdigest())
