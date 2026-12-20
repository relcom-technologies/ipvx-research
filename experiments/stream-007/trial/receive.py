"""Offline receiver test against the kit's public fixtures, with no external IO."""
import base64, hashlib, hmac, json, struct, sys, traceback, zipfile
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def H(x):
    return hashlib.sha256(x).digest()

def N(x):
    return int.from_bytes(x,'big')

def be(x,n=32):
    return x.to_bytes(n,'big')

def D(name):
    return b'IPvX-BCP/0.2/'+name+b'\0'

root='experiments/stream-007/evidence/'
kit=zipfile.ZipFile(sys.argv[1])
index=json.loads(kit.read(root+'inputs.json'))
assert index['schema']=='STREAM-007/replay/1'
raw=kit.read(index['fixture'])
assert H(raw).hex()==index['fixture_sha256']
fixture=json.loads(raw)
profile=bytes.fromhex(fixture['profile'])
nodes={node['nft']:node for node in fixture['nodes']}
def verify(n,sig,text):
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(nodes[n]['signing_key'])).verify(sig,text)

def process(t,out):
    src=t['source']
    total=t['total']
    final=t['mode']=='final'
    B=((total-1)//10240 if final else total//20480)*10240
    path=[[1,3,4,7,13,19,22,2],[1,23,24,27,33,39,42,2]]
    if src==2:
        path=[a[::-1] for a in path]
    raw=kit.read(root+t['capture'])
    assert H(raw).hex()==t['sha256']
    assert struct.unpack_from('<IHHIIII',raw)==(0xa1b2c3d4,2,4,0,0,65535,1)
    packets=[]
    pos,prev,tap=24,0,-1
    while pos<len(raw):
        sec,us,n,m=struct.unpack_from('<4I',raw,pos)
        pos+=16
        frame=raw[pos:pos+n]
        pos+=n
        rx=t['observed_us'][len(packets)]
        stamp=sec*1000000+us-t['anchor_us']
        assert tap<stamp and prev<=stamp<=rx and prev<rx
        prev,tap=rx,stamp
        assert n==m==len(frame) and frame[12:14]==b'\x88\xb5'
        p=frame[14:]
        assert p[:6]==b'BCP0\x00\x02' and p[12:44]==profile and N(p[8:10])==len(p)
        packets.append(p)
    out.update(control_frames=len(packets),interrupted=B)
    assert len(packets)==320+14*len(t['renewals'])==len(t['receiver'])==len(t['observed_us'])
    assert bytes(p[6] for p in packets[:292])==bytes([1,2,3])*52+bytes([4])*136
    sessions={}
    for i in range(2,156,3):
        q,p=packets[i-1:i+1]
        a,b=N(p[44:76]),N(p[76:108])
        session=H(D(b'session')+profile+p[44:292])
        assert session==p[292:324] and q[44:324]==p[44:324]
        verify(b,q[-64:],D(b'challenge')+q[:-64])
        verify(a,p[-64:],D(b'confirm')+p[:-64])
        sessions[a,b]=sessions[b,a]=session
    suite=hpke.Suite(hpke.KEM.X25519,hpke.KDF.HKDF_SHA256,hpke.AEAD.CHACHA20_POLY1305)
    keys,contexts=[],[]
    for k,size in enumerate((144,154,144,186)):
        lane,reverse=divmod(k,2)
        route=path[lane][::-1] if reverse else path[lane]
        offset=292+7*k
        p=packets[offset]
        head,imm=p[:44],p[44:-208]
        assert p[6]==5+reverse and len(imm)==896+128+size
        assert imm[:80].hex()==fixture['checkpoint'] and imm[354]==8
        assert imm[360:616]==b''.join(map(be,route))
        assert N(imm[100:132])==route[0] and N(imm[152:184])==route[-1]
        assert N(imm[356:358])==size
        verify(route[0],imm[-64:],D(b'packet')+head+imm[:-64])
        for h,(a,b) in enumerate(zip(route,route[1:])):
            q=packets[offset+h]
            hop=q[-208:]
            assert q[:-208]==head+imm and hop[48:80]==H(imm)
            assert hop[:32]==sessions[a,b] and hop[40]==h
            assert hop[80:144]==be(a)+be(b) and t['receiver'][offset+h]==b
            verify(a,hop[-64:],D(b'hop')+head+hop[:144])
        enc,ct=imm[896:928],imm[960:-64]
        assert H(ct)==imm[928:960]
        private=X25519PrivateKey.from_private_bytes(H(f'IPvX/ROUTE-003/encrypt/{route[-1]}'.encode()))
        assert private.public_key().public_bytes_raw().hex()==nodes[route[-1]]['encryption_key']
        plain=suite.decrypt(enc+ct,private,D(b'hpke-info')+head+imm[:896])
        if not reverse:
            assert plain[:4]==b'IXO3' and plain[124:]==be(lane,1)+bytes(3)
            assert any(plain[4:20]) and N(plain[20:28])==total
            if lane==0:
                common=plain[4:60]
            assert common==plain[4:60]
            msg=H(b'IPvX/IXO3/open\0'+plain)
            req=H(plain)
            assert imm[240:272]==msg and imm[304:336]==req
            contexts.append(H(imm))
            keys.extend([plain[60:92],plain[92:124]])
        else:
            result=H(b'IPvX/IXO3/ready\0'+b''.join(contexts)) if lane else b''
            assert plain==be(src)+msg+req+be(lane+1,1)+bytes(7)+be(len(result),2)+H(result)+result
    assert len(set(keys))==4 and all(map(any,keys))
    assert len(set(contexts))==2 and all(map(any,contexts))
    digest=common[24:]
    out.update(openings=2,receipt_phases=[1,2])
    grants=[[],[]]
    for i,r in enumerate(t['renewals']):
        lane=r['index']
        start,end=r['start_us'],r['end_us']
        limit=start+4500000
        assert 0<=end-start<500000 and limit<=190000000
        assert lane or end<=t['kill_confirmed_us']
        if grants[lane]:
            assert end<grants[lane][-1][1]<limit
        grants[lane].append([end,limit])
        assert all(p[6]==4 for p in packets[320+i*14:334+i*14])
    out.update(grants_us=grants)
    def live(lane,time):
        return any(lo<=time<hi for lo,hi in grants[lane])
    observed={}
    for node,samples in t['samples'].items():
        floor=-1
        for sample in samples:
            time=sample['us']
            assert time>=floor
            floor=time
            frame=base64.b64decode(sample['raw'],validate=True)
            head=frame[14:78]
            magic,kind,hop,count,ctx,first,where,sequence=struct.unpack('>4sBBH32sQQQ',head)
            assert magic==b'IXB2' and kind in (1,2)
            lane=contexts.index(ctx)
            route=path[lane] if kind==1 else path[lane][::-1]
            a,b=route[hop:hop+2]
            assert int(node)==b and frame[:14]==b'\x02'+be(b,5)+b'\x02'+be(a,5)+b'\x88\xb6'
            assert live(lane,time)
            T=H(f'IPvX/ROUTE-003/bulk/{a}/{b}'.encode())
            link=H(b'IPvX/STREAM-002/lab-link\0'+T+ctx+sessions[a,b])
            assert hmac.compare_digest(hmac.digest(link,frame[:-32],'sha256'),frame[-32:])
            seq=(where-B*lane)//1280 if kind==1 else (first-B*lane)//10240
            assert sequence==1+seq
            assert count==(min(10240,total-first)+1279)//1280
            key=(lane,first,kind,where,hop)
            assert key not in observed
            observed[key]=(time,frame[78:-32],head[:5]+head[6:56])
    out['sampled_frames']=len(observed)
    seen=set()
    received={}
    duplicate=0
    attempt,retry,recovered=[t['sender_us'][x] for x in ('attempt','retry','recovered')]
    kill=t['kill_confirmed_us']
    assert attempt<=kill<=retry<=recovered and live(1,recovered)
    assert (5000000 if final else 1000000)<=retry-attempt<=recovered-attempt<(7000000 if final else 2000000)
    out.update(recovery_us=recovered-attempt,retry_wait_us=retry-attempt)
    starts=list(range(0,total,10240)) if total==40961 else [0,B-10240,B,999997440]
    last_time=0
    for first in starts:
        stop=min(total,first+10240)
        for lane in ([0,1] if first==B else [int(first>B)]):
            cut=first==B and lane==0
            if first==B:
                last_time=max(last_time,retry if lane else attempt)
            def follow(kind,where,halt):
                route=path[lane] if kind==1 else path[lane][::-1]
                hops=route.index(7) if halt else 7
                when=last_time
                for hop in range(hops):
                    time,sealed,aad=observed.pop((lane,first,kind,where,hop))
                    assert when<=time
                    when=time
                    if hop==0:
                        packet=(sealed,aad)
                    assert packet==(sealed,aad)
                idx=2*lane+kind-1
                nonce=sealed[:12]
                assert (idx,nonce) not in seen
                seen.add((idx,nonce))
                return when,AESGCM(keys[idx]).decrypt(nonce,sealed[12:],aad)
            times=[]
            for pos in range(first,stop,1280):
                halt=cut and not final and pos==first+8960
                when,data=follow(1,pos,halt)
                times.append(when)
                assert len(data)==min(total-pos,1280)
                if halt:
                    continue
                if pos in received:
                    assert lane==1 and first==B and data==received[pos]
                    duplicate+=len(data)
                else:
                    received[pos]=data
            last_time=max(times)
            if cut and not final:
                assert last_time<=kill
                continue
            if stop==total and total==40961:
                rebuilt=b''.join(received[x] for x in range(0,total,1280))
                assert len(rebuilt)==total and H(rebuilt)==digest
                out['reconstructed_sha256']=H(rebuilt).hex()
            last_time,ack=follow(2,stop,cut)
            assert ack==(digest if stop==total else b'')
            if cut:
                assert last_time<=kill
            elif first==B:
                assert last_time<=recovered
    assert not observed
    ranges=[]
    for first in starts:
        stop=min(total,first+10240)
        sample=b''.join(received[x] for x in range(first,stop,1280))
        assert sample==hashlib.shake_256(bytes(range(16))+be(first,4)).digest(stop-first)
        if ranges and ranges[-1][1]==first:
            ranges[-1][1]=stop
        else:
            ranges.append([first,stop])
    out.update(distinct_bytes=sum(map(len,received.values())),duplicate_bytes_compared=duplicate,
               ranges_half_open=ranges,opening_sha256=digest.hex(),result='match')

report={'scope':'Offline ZIP receiver reconstruction from signed IXO3 packets, HPKE receipts, IXB2 HMAC and GCM, observed route sessions, grants and timing. SHAKE comparison after assembly.',
        'omissions':'No route selection, registry policy, HELLO or advertisements validation, full control replay, process or disk evidence. Large file digests are advertised only. No inference over gaps.', 'trials':[]}
for t in index['trials']:
    out={'capture':t['capture']}
    report['trials'].append(out)
    try:
        process(t,out)
    except Exception as exc:
        out.update(result='error',error=type(exc).__name__,line=traceback.extract_tb(exc.__traceback__)[-1].lineno)
    print({k:v for k,v in out.items() if k!='grants_us'})
with open(sys.argv[2],'x') as output:
    json.dump(report,output,indent=2)
    output.write('\n')
