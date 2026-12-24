"""Offline participant, revision 1. Treat the clock and public registry as given."""
from pathlib import Path
from hashlib import sha256
from collections import defaultdict
import json
import struct

base = Path(__file__).resolve().parent
folder = base / 'exercise'
def digest(data):
    return sha256(data).hexdigest()

def load(name):
    return json.loads((folder / name).read_bytes())

inventory = {}
for line in (folder / 'SHA256SUMS.txt').read_text().splitlines():
    checksum, name = line.split()
    assert name in {f'{c}/{f}' for c in 'ABCDE' for f in ('index.json','control.pcap')} | {
        'wire-format.json','START.md','registry.json','answer-template.json'}
    assert digest((folder / name).read_bytes()) == checksum
    inventory[name] = checksum
assert len(inventory) == 14
registry = load('registry.json')
answer = load('answer-template.json')
edges = {(e['source'],e['destination']): e for e in registry['edges']}
connections = {(c['source'],c['destination']): c for c in registry['connections']}
mac = {x['nft']:bytes.fromhex(x['mac']) for x in registry['interfaces']}
adj = {n:{b for a,b in edges if a == n} for n in mac}
utc = registry['utc']

def num(data, off, size=8):
    return int.from_bytes(data[off:off+size], 'big')

def link(a,b):
    return tuple(sorted((a,b)))

def frames(case, index):
    raw = (folder / case / 'control.pcap').read_bytes()
    assert digest(raw) == index['capture_sha256']
    assert raw[:4] == bytes.fromhex('d4c3b2a1') and struct.unpack_from('<I',raw,20)[0] == 1
    pos = 24
    last = -1
    for a,b,tx,rx in index['frames']:
        sec, us, n, original = struct.unpack_from('<IIII',raw,pos)
        assert n == original and (sec-utc)*1000000+us == rx >= last and tx <= rx
        last = rx
        pos += 16
        frame = raw[pos:pos+n]
        pos += n
        k = frame[20]
        assert k in (1,2,3,4) and (a,b) in edges
        assert frame[:6] == (b'\xff'*6 if k == 1 else mac[b])
        assert frame[6:12] == mac[a] and frame[12:20] == b'\x88\xb5BCP0\x00\x02'
        assert num(frame,22,2) == n-14 and frame[26:58].hex() == registry['profile']
        yield a,b,tx,rx,k,frame[58:]
    assert pos == len(raw)

def solve(summary):
    case = summary['case']
    index = load(case+'/index.json')
    nodes = {x['nft']:dict(x) for x in registry['nodes']}
    assert len(nodes) == len(index['roster'])
    for n, keys in enumerate(index['roster'],1):
        nodes[n]['ed25519'],nodes[n]['x25519'] = keys
    windows = {int(n):w for n,w in index['windows'].items()}
    restarted = sorted(n for n,w in windows.items() if len(w)>1)
    def generation(n,t):
        return next((g for g,(start,end) in enumerate(windows[n]) if start<=t<end),None)
    def permitted(e):
        return (e and e['status']==1 and e['traffic_mask']&1 and e['max_ciphertext']>=224
                and all(nodes[e[f]]['status']==1 and nodes[e[f]]['epoch']==e[f+'_epoch']
                        for f in ['source','destination']))
    def candidate(a,b,body):
        p = body[168]
        assert 1 <= p <= 8 and len(body)+44 == 240+144*p
        ids = [num(body,172+40*i,32) for i in range(p)]
        if ids[0]!=a or ids[-1]!=3-b:
            return
        path = (b,*ids)
        if len(set(path)) != len(path) or len(path)>8:
            return
        conn = connections.get((b,3-b))
        if not permitted(conn) or p > conn['max_hops']:
            return
        cost = 0
        for i,(src,dst) in enumerate(zip(path,path[1:])):
            if num(body,204+40*i)!=nodes[dst]['epoch']:
                return
            e = edges.get((src,dst))
            if not permitted(e) or e['rule'] not in conn['allowed_edges']:
                return
            if i:
                start = 172+40*(p+i-1)
                if body[start:start+32].hex()!=e['rule'] or num(body,start+32)!=e['version']:
                    return
            cost += e['cost']
        return path,cost

    stats = defaultdict(int)
    hellos = {}
    last = {}
    accepted = {}
    challenges = {}
    completed = defaultdict(list)
    adverts = []
    for a,b,tx,rx,k,body in frames(case,index):
        pair = link(a,b)
        ga,gb = generation(a,tx),generation(b,rx)
        assert ga is not None
        if k == 1:
            assert num(body,0,32)==a and num(body,32)==nodes[a]['epoch'] and body[154:160]==mac[a]
            key = a,b,ga
            if key in hellos:
                stats['retries'] += 1
            hellos.setdefault(key,(tx,rx))
            if rx < windows[b][0][0]:
                stats['preboot_drops'] += 1
            elif gb is not None:
                if rx-last.get((b,gb),-1000000) < 1000000:
                    stats['rate_rejections'] += 1
                else:
                    last[b,gb] = rx
                    accepted[a,b] = body[40:72]
        elif k in (2,3):
            i,j = (b,a) if k == 2 else (a,b)
            assert num(body,0,32)==i and num(body,32,32)==j
            assert body[144:156]==mac[i]+mac[j] and accepted[i,j]==body[80:112]
            if k == 2:
                challenges[i,j] = body[:280]
            else:
                assert challenges.pop((i,j)) == body[:280]
                completed[pair].append((rx,a,body[248:280],num(body,240)))
                stats['sessions'] += 1
        else:
            if gb is None:
                if b in restarted and windows[b][0][1] <= rx < windows[b][1][0]:
                    stats['outage_drops'] += 1
                continue
            start = windows[b][gb][0]
            established,_,session,expiry = completed[pair][-1]
            if established < start:
                assert gb and session == body[:32]
                stats['stale_rejections'] += 1
                continue
            assert body[:32]==session and utc+rx//1000000<=expiry
            if gb and any(completed[link(b,x)][-1][0]<start for x in adj[b]):
                stats['held'] += 1
            if b in (1,2):
                result = candidate(a,b,body)
                if result:
                    adverts.append((b,gb,rx,num(body,152),num(body,160),*result))
    assert set(completed)=={link(a,b) for a,b in edges}
    stats['setup_us'] = max(history[0][0] for history in completed.values())
    stats['reconnect_us'] = [max(completed[link(n,x)][-1][0] for x in adj[n])-windows[n][1][0]
                             for n in restarted]
    for (a,b),history in completed.items():
        stats['reversals'] += int(history[0][1]!=history[-1][1])
        if (a,b,1) in hellos and (b,a,1) in hellos:
            tx1,rx1 = hellos[a,b,1]
            tx2,rx2 = hellos[b,a,1]
            stats['crossings'] += int(max(tx1,tx2)<=min(rx1,rx2))
    for k in summary:
        if k!='case':
            summary[k]=stats[k]
    print(summary)
    for row in answer['decisions']:
        if row['case']!=case:
            continue
        t,s = row['at_us'],row['source']
        now = utc+t//1000000
        paths = {path:cost for b,g,rx,issued,expires,path,cost in adverts
                 if b==s and g==generation(s,t) and rx<=t<=rx+5000000 and issued<=now<=expires}
        cost,_,path = min(((cost,len(path)-1,path) for path,cost in paths.items()), default=(0,0,()))
        row.update(cost=cost,count=len(paths),path=list(path))
        print(s,t,len(paths),cost,path)

for item in answer['links']:
    solve(item)
out = json.dumps(answer,indent=2).encode()+b'\n'
(base/'answer.json').write_bytes(out)
print('answer.json SHA-256',digest(out))
