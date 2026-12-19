"""One-process signed-frame exercise, limited to START.md; no sockets or key files."""
import hashlib
import json
import secrets
import sys
import platform
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

assert __debug__
HERE = Path(__file__).resolve().parent
def read(name):
    return json.loads((HERE.parent / 'component-task' / name).read_bytes())

reg = read('registry.json')
wire = read('wire-format.json')
params = read('parameters.json')['constants']
base = reg['utc']
profile = bytes.fromhex(reg['profile'])
etype = bytes.fromhex(wire['ethernet']['ethertype_hex'])
nodes = {n['nft']: n for n in reg['nodes']}
mac = {i['nft']: bytes.fromhex(i['mac']) for i in reg['interfaces']}
edge = {(e['source'], e['destination']): e for e in reg['edges']}
neighbors = {n: {b if a == n else a for a,b in edge if n in (a,b)} for n in nodes}
us = 1_000_000

def pack(x, size=8):
    return x.to_bytes(size, 'big')

def get(b):
    return int.from_bytes(b, 'big')

def sha(b):
    return hashlib.sha256(b).digest()

def domain(label):
    return b'IPvX-BCP/0.2/' + label.encode('ascii') + b'\x00'

def compact(x):
    return json.dumps(x, separators=(',',':'), ensure_ascii=True).encode('ascii')

def checkpoint(roster):
    ns = [[n, nodes[n]['owner'], nodes[n]['epoch'], *roster[n-1],
           nodes[n]['status'], nodes[n]['roles']] for n in sorted(nodes)]
    def rules(name, fields):
        return [[sorted(r[f]) if f == 'allowed_edges' else r[f] for f in fields.split()]
                for r in sorted(reg[name], key=lambda v:v['rule'])]
    prefix = 'rule source destination version source_epoch destination_epoch '
    es = rules('edges', prefix+'cost max_ciphertext traffic_mask status')
    cs = rules('connections', prefix+'traffic_mask max_hops max_ciphertext status allowed_edges')
    root = sha(compact([ns,es,cs]))
    return pack(1) + sha(profile + root) + root + pack(base)

def utc(t):
    return base + t // us

def epoch(n):
    assert nodes[n]['status'] == 1
    return pack(nodes[n]['epoch'])

def roles(n):
    return pack(nodes[n]['roles'],1)

def edge_bytes(a,b):
    e = edge[a,b]
    assert e['status']==1 and epoch(a)==pack(e['source_epoch']) and epoch(b)==pack(e['destination_epoch'])
    return bytes.fromhex(e['rule']) + pack(e['version'])

def preferred(a,b):
    return (-len(neighbors[a]),a) < (-len(neighbors[b]),b)

def header(kind,size):
    assert 44 <= size <= params['mtu']
    return b'BCP0\x00\x02' + pack(kind,1) + bytes(1) + pack(size,2) + bytes(2) + profile

def ethernet(src,dst,k):
    return (b'\xff'*6 if k == 1 else mac[dst]) + mac[src] + etype

def signed(src,dst,k,body,signer):
    kind = {1:'hello',2:'challenge',3:'confirm',4:'route-link'}[k]
    payload = header(k,44+len(body)+64)+body
    return ethernet(src,dst,k) + payload + signer.sign(domain(kind)+payload)

def hello(src,cp,nonce):
    return pack(src,32) + epoch(src) + nonce + cp + roles(src) + bytes(1) + mac[src]

def transcript(a,b,na,nb,cp):
    assert a != b and mac[a] != mac[b] and na != nb and any(na) and any(nb)
    tr = (pack(a,32)+pack(b,32)+epoch(a)+epoch(b)+na+nb+mac[a]+mac[b]+cp+
          roles(a)+roles(b)+bytes(2)+pack(base+200))
    assert len(tr) == wire['handshake']['transcript_bytes']
    return tr + sha(domain('session')+profile+tr)

def path_bytes(path):
    return (b''.join(pack(n,32)+epoch(n) for n in path) +
            b''.join(edge_bytes(a,b) for a,b in zip(path,path[1:])))

def suffix(meta,path):
    return domain('route-node') + profile + meta + pack(len(path),1) + path_bytes(path)

def route(path,keys,receiver,sid,seq,cp,nonce,t):
    count = len(path)
    issue = utc(t)
    meta = cp + nonce + pack(issue) + pack(issue + (2 if count == 1 else 30))
    sigs = b''.join(keys[n].sign(suffix(meta,path[i:])) for i,n in enumerate(path))
    body = sid+pack(seq)+meta+pack(count,1)+bytes(3)+path_bytes(path)+sigs
    return signed(path[0],receiver,4,body,keys[path[0]])

@dataclass
class Port:
    attempt: tuple | None = None
    sid: bytes | None = None
    provisional: bool = False
    answered: bool = False
    tx: int = 0
    rx: int = 0

    def install(self,sid,provisional):
        self.sid = sid
        self.attempt = None
        self.provisional = provisional
        self.tx = self.rx = 0

class Router:
    def __init__(self,n,identity,cp,public,fresh,recovery):
        self.n = n
        self.key, self.enc = identity
        self.cp = cp
        self.public = public
        self.fresh = fresh
        self.recovery = recovery
        self.ports = {p:Port() for p in sorted(neighbors[n])}
        assert len(self.ports) == 2 and nodes[n]['roles'] == 2
        self.last = 0
        self.last_hello = -us
        self.budget = params['control_burst'] * us

    def ready(self):
        return all(s.sid and not s.provisional for s in self.ports.values())

    def probes(self):
        if self.recovery:
            return [p for p,s in self.ports.items() if s.provisional or (not s.sid and not s.answered)]
        return [p for p,s in self.ports.items() if not s.sid and preferred(self.n,p)]

    def event(self,op,p,t,frame):
        assert self.last <= t < 200*us
        self.budget = min(params['control_burst']*us,self.budget+(t-self.last)*params['control_frames_per_second'])
        self.last = t
        for port in self.ports.values():
            if port.attempt and t > port.attempt[2] + params['pending_handshake_seconds']*us:
                port.attempt = None
        out,disposition,code = None,'',''
        if op == 'boot':
            assert not p and frame is None
        elif op == 'hello':
            assert p in self.probes() and frame is None
            nonce = self.fresh()
            self.ports[p].attempt = (2,nonce,t)
            out = signed(self.n,p,1,hello(self.n,self.cp,nonce),self.key)
        else:
            assert op == 'rx' and p in self.ports and frame
            self.budget -= us
            assert self.budget >= 0
            result = self.receive(p,t,frame)
            if isinstance(result,bytes):
                out = result
            elif result in ('POLICY_DENIED','AUTH_FAILED'):
                disposition,code = 'reject',result
            elif result is not None:
                assert result in ('hold','superseded','prefer')
                disposition = result
        idle = all(not s.attempt for s in self.ports.values())
        return self.ready(),self.probes(),idle,disposition,code,out

    def receive(self,p,t,f):
        n = self.n
        s = self.ports[p]
        assert 58 <= len(f) <= 1514
        k = f[20]
        assert k in (1,2,3,4) and f[:14]==ethernet(p,n,k) and f[14:58]==header(k,len(f)-14)
        body = f[58:-64]
        if k == 1:
            assert len(f)==14+wire['hello']['frame_bytes'] and body[153]==0
        elif k in (2,3):
            assert len(f)==14+wire['handshake']['frame_bytes'] and body[238:240]==bytes(2)
        else:
            count = body[168]
            assert 1 <= count <= params['max_path_nodes'] and len(f)==14+240+144*count and body[169:172]==bytes(3)
            if body[:32] != s.sid:
                assert self.recovery and (s.sid is None or s.provisional)
                return 'AUTH_FAILED'
            assert get(body[32:40]) > s.rx
        label = ('','hello','challenge','confirm','route-link')[k]
        self.public[p].verify(f[-64:],domain(label)+f[14:-64])
        assert base <= utc(t) <= base+params['max_state_age_seconds']
        edge_bytes(p,n)
        edge_bytes(n,p)
        if k == 1:
            nonce = body[40:72]
            assert any(nonce) and body==hello(p,self.cp,nonce)
            if t-self.last_hello < us:
                return 'POLICY_DENIED'
            self.last_hello = t
            if self.recovery and not s.sid and preferred(n,p) and s.attempt and s.attempt[0]==2:
                return 'prefer'
            tr = transcript(p,n,nonce,self.fresh(),self.cp)
            s.attempt = (3,tr[-32:],t)
            if self.recovery and not preferred(n,p):
                s.answered = True
            return signed(n,p,2,tr,self.key)
        if k in (2,3):
            a,b = (n,p) if k == 2 else (p,n)
            assert body==transcript(a,b,body[80:112],body[112:144],self.cp)
            assert 0 <= get(body[240:248])-utc(t) <= params['session_lifetime_seconds']
            sid = body[-32:]
            expected = body[80:112] if k==2 else sid
            if not s.attempt or s.attempt[:2] != (k,expected):
                return 'superseded'
            replacing = s.sid is not None
            s.install(sid,k==2 and self.recovery)
            if k == 2:
                return signed(n,p,3,body,self.key)
            if self.recovery or replacing:
                s.tx += 1
                return route([n],{n:self.key},p,sid,s.tx,self.cp,self.fresh(),t)
            return
        assert utc(t) <= base+200
        seq = get(body[32:40])
        issue,expires = get(body[152:160]),get(body[160:168])
        assert issue <= utc(t)+params['clock_skew_seconds'] and utc(t) <= expires
        assert expires-issue == (2 if count==1 else params['route_signature_lifetime_seconds'])
        assert body[40:120]==self.cp and any(body[120:152])
        path = [get(body[i:i+32]) for i in range(172,172+40*count,40)]
        assert path[0]==p and n not in path and len(set(path))==count
        end = 172+80*count-40
        assert body[172:end]==path_bytes(path)
        for i,node in enumerate(path):
            offset = end + i*64
            self.public[node].verify(body[offset:offset+64],suffix(body[40:168],path[i:]))
        if count == 1:
            assert s.provisional and seq==1 and issue in (utc(t)-1,utc(t))
        else:
            assert path[-1] in (1,2) and all(nodes[x]['roles']==2 for x in path[:-1])
        s.rx = seq
        s.provisional = False
        if count == 1:
            return
        assert not self.ready(), 'START.md never establishes the second port'
        return 'hold'

def new_nonce_source():
    used = set()
    def nonce():
        b = secrets.token_bytes(32)
        assert any(b) and b not in used
        used.add(b)
        return b
    return nonce

def pubpair(pair):
    return [k.public_key().public_bytes_raw().hex() for k in pair]

class Trial:
    def __init__(self):
        self.devices = {}
        self.identity = {n:(Ed25519PrivateKey.generate(),X25519PrivateKey.generate()) for n in nodes}
        self.roster = [pubpair(self.identity[n]) for n in range(1,43)]
        pubs = {k for pair in self.roster for k in pair}
        assert len(pubs)==84 and '00'*32 not in pubs
        self.public = {n:pair[0].public_key() for n,pair in self.identity.items()}
        self.keys = {n:pair[0] for n,pair in self.identity.items()}
        self.cp = checkpoint(self.roster)
        self.fresh = new_nonce_source()
        self.sids = {}
        self.rows = []
        self.boot(7,0)
        self.boot(13,0)

    def desc(self,f):
        if f is None:
            return None
        k = f[20]
        if k==1:
            return [k,len(f)]
        sid = f[58:90] if k==4 else f[-96:-64]
        seq = str(get(f[90:98])) if k==4 else None
        return [k,len(f),self.sids.setdefault(sid,len(self.sids)+1),seq]

    def step(self,n,op,peer,t,f=None):
        d = self.desc(f)
        ready,probes,idle,disp,code,out = self.devices[n].event(op,peer,t,f)
        outputs = [[peer,self.desc(out)]] if out else []
        self.rows.append([n,op,peer,t,d,ready,probes,idle,disp,code,outputs])
        return out

    def boot(self,n,t):
        assert self.cp==checkpoint(self.roster) and pubpair(self.identity[n])==self.roster[n-1]
        self.devices[n] = Router(n,self.identity[n],self.cp,self.public,self.fresh,n in self.devices)
        self.step(n,'boot',0,t)

    def timer(self,n,p,t):
        return self.step(n,'hello',p,t)

    def rx(self,n,p,t,f):
        return self.step(n,'rx',p,t,f)

    def ordinary(self,receiver,confirm,t,seq=1):
        assert confirm[20]==3
        path = [13,19,22,2] if receiver==7 else [7,4,3,1]
        return route(path,self.keys,receiver,confirm[-96:-64],seq,self.cp,self.fresh(),t)

def discovery(q):
    replies = []
    for i in range(63):
        t = 100000+3200000*i
        replies.append(q.rx(13,7,t+100,q.timer(7,13,t)))
    for i,dt in [(0,200),(61,300),(62,400)]:
        c = q.rx(7,13,t+dt,replies[i])
    q.rx(13,7,t+500,c)
    for n,p in [(7,13),(13,7)]:
        q.rx(n,p,t+600,q.ordinary(n,c,t+600))

def repeats(q,pending):
    confirms = []
    for i in range(200):
        t = 100000+us*i
        if i:
            q.boot(7,t-400000)
        h = q.timer(7,13,t)
        ch = q.rx(13,7,t+100,h)
        c = q.rx(7,13,t+200,ch)
        confirms.append(c)
        if pending and 0 < i < 199:
            if i==20:
                q.rx(13,7,t+800,saved)
            continue
        if pending and i==199:
            q.rx(13,7,t+300,confirms[1])
            q.rx(13,7,t+400,confirms[198])
        ret = q.rx(13,7,t+500,c)
        if i:
            q.rx(7,13,t+600,ret)
        q.rx(13,7,t+700,q.ordinary(13,c,t+700))
        if pending and not i:
            saved = q.ordinary(13,c,t+800,2)

def crossed(q):
    q.boot(7,0)
    timer = 400000
    for i in range(201):
        t = 400000+us*i if i<200 else 199500000
        while timer <= t:
            for peer in [4,13]:
                q.timer(7,peer,timer)
            timer += 3200000
        q.boot(13,t-400000)
        frame = q.timer(13,7,t)
        q.rx(7,13,t,frame)

if __name__ == '__main__':
    print(sys.version,platform.machine(),cryptography.__version__,flush=True)
    sample = read('checkpoint-example.json')
    assert checkpoint(sample['roster']).hex()==sample['checkpoint']
    print('public checkpoint OK',flush=True)
    dest = HERE/'answers'
    dest.mkdir()
    for name,schedule in [('discovery',discovery),('pending',lambda q: repeats(q,True)),
                          ('renew',lambda q: repeats(q,False)),('crossed',crossed)]:
        print('begin',name,flush=True)
        q = Trial()
        schedule(q)
        data = compact(q.rows)
        with (dest/(name+'.json')).open('xb') as f:
            f.write(data)
        print(name,len(q.rows),sha(data).hex(),len(data),'bytes',len(q.sids),'sessions',
              Counter(r[1] for r in q.rows),Counter((r[8],r[9]) for r in q.rows if r[8]),
              'sent',Counter(fr[0] for r in q.rows for _,fr in r[-1]),
              'ready',sum(r[5] for r in q.rows),'idle',sum(r[7] for r in q.rows),flush=True)
        del q
