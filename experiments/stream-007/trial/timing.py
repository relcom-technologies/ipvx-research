"""Input-only STREAM-007 time and wire coverage check. Run once in an empty directory."""
from zipfile import ZipFile
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import base64, json, struct, sys
z=ZipFile(sys.argv[1])
root='experiments/stream-007/evidence/'
d=json.loads(z.read(root+'inputs.json'))
assert d['schema']=='STREAM-007/replay/1'
assert d['fixture']=='experiments/route-003/evidence/inputs.json'
assert sha256(z.read(d['fixture'])).hexdigest()==d['fixture_sha256']
expected={(s,n,m) for s in (1,2) for n,m in [(40961,'prefix7'),(40961,'final'),(10**9,'prefix7')]}
assert len(d['trials'])==6 and {(t["source"],t["total"],t["mode"]) for t in d["trials"]}==expected
def trial(t):
    s,N,m=t['source'],t['total'],t['mode']
    c=t['capture']
    assert c==f'{"ab"[s-1]}-{N}-{m}/control.pcap'
    dif=[]
    def check(ok,name):
        if not ok and name not in dif: dif.append(name)
    p=z.read(root+c)
    assert sha256(p).hexdigest()==t['sha256']
    assert struct.unpack_from('<IHHIIII',p)==(0xa1b2c3d4,2,4,0,0,65535,1)
    o=t['observed_us']; rr=t['receiver']; g=t['renewals']; k=t['kill_confirmed_us']
    assert len(o)==len(rr)==320+14*len(g)
    i=24; taps=[]
    while i<len(p):
        sec,us,L,H=struct.unpack_from('<IIII',p,i); i+=16
        frame=p[i:i+L]; i+=L
        assert us<10**6 and len(frame)==L==H<=65535 and frame[12:14]==b'\x88\xb5'
        j=len(taps)
        tap=sec*10**6+us-t['anchor_us']
        check((o[j-1] if j else 0)<=tap<=o[j] and (not j or (o[j]>o[j-1] and tap>taps[-1])),'control timing')
        taps.append(tap)
    assert len(taps)==len(o)
    paths=[[1,3,4,7,13,19,22,2],[1,23,24,27,33,39,42,2]]
    if s==2: paths=[x[::-1] for x in paths]
    assert len(t['opens'])==2
    for a,r in enumerate(t['opens']):
        h=292+14*a; path=paths[a]
        check(a==r['index'] and rr[h:h+14]==path[1:]+path[-2::-1],'opening route')
        check(o[h-1]<=r['picked_us']<=taps[h] and o[h+6]<=r['return_us']<=taps[h+7],'opening timing')
    grants=[[],[]]; prev=o[319]; last=None
    for j,r in enumerate(g):
        a,b,e=r['index'],r['start_us'],r['end_us']
        path=paths[a]; h=320+j*14
        check(rr[h:h+14]==path[-2::-1]+path[1:],'renewal route')
        check(prev<=b<=taps[h]<=o[h+13]<=e and e-b<500000,'renewal time')
        check(last!=1 or b-prev>=1500000,'wait before next round')
        check(a==1 or e<=k,'renewal after kill')
        check(not grants[a] or e<=grants[a][-1][1],'continuity')
        check(b+4500000<=190000000,'deadline')
        grants[a].append([e,b+4500000])
        last,prev=a,e
    def live(a,u):
        return any(l<=u<r for l,r in grants[a])
    prefix=m=='prefix7'
    B=(N//20480 if prefix else (N-1)//10240)*10240
    starts=list(range(0,N,10240)) if N==40961 else [0,B-10240,B,((N-1)//10240)*10240]
    groups=defaultdict(list); contexts={}; received=[]; count=Counter()
    for node,samples in t['samples'].items():
        prev=-1
        for record in samples:
            u=record['us']; f=base64.b64decode(record['raw'],validate=True)
            check(u>prev,'node times'); prev=u
            assert int(node)==f[5] and f[12:18]==b'\x88\xb6IXB2'
            typ,hop,n,ctx,F,pos,q=struct.unpack_from('>BBH32sQQQ',f,18)
            assert typ in (1,2) and hop<7
            a,=[idx for idx,path in enumerate(paths) if (path if typ==1 else path[::-1])[hop:hop+2]==[f[11],f[5]]]
            check(contexts.setdefault(a,ctx)==ctx,'lane context')
            check(live(a,u),'ingress outside completed grant')
            check(a==1 or u<=k,'primary after kill')
            stop=min(N,F+10240)
            check(n==(stop-F+1279)//1280,'chunk count')
            size=min(1280,N-pos) if typ==1 else 32*int(stop==N)
            check(len(f)==138+size,'wire length')
            base=a*B
            check(q==1+((pos-base)//1280 if typ==1 else (F-base)//10240),'sequence')
            groups[a,F,typ,pos].append((hop,u,f[78:-32]))
            count['data' if typ==1 else 'ack']+=1
            if hop==6 and typ==1: received.append((pos,pos+size,a))
    check(len(set(contexts.values()))==2,'two contexts')
    times={}; captured=set()
    for key,hops in groups.items():
        a,F,typ,pos=key
        path=paths[a][::1 if typ==1 else -1]
        cut=a==0 and F==B and ((prefix and typ==1 and pos==B+7*1280) or (not prefix and typ==2))
        end=path.index(7) if cut else 7
        hops.sort()
        check([x[0] for x in hops]==list(range(end)),'hop coverage')
        check(all(x[1]<y[1] for x,y in zip(hops,hops[1:])),'hop causality')
        check(len({x[2] for x in hops})==1,'seal consistency')
        times[key]=(hops[0][1],hops[-1][1])
    ranges=[]; overlap=0
    for start,stop,a in sorted(received):
        if ranges and start<=ranges[-1][1]:
            overlap+=min(stop,ranges[-1][1])-start
            ranges[-1][1]=max(stop,ranges[-1][1])
        else: ranges.append([start,stop])
    check(overlap==(7*1280 if prefix else N-B),'retry overlap')
    check(sum(y-x for x,y in ranges)==sum(min(10240,N-F) for F in starts),'unique coverage')
    U=t['sender_us']; attempt,retry,rec=[U[x] for x in ['attempt','retry','recovered']]
    prev=0
    for F in starts:
        stop=min(N,F+10240)
        for a in ([0,1] if F==B else [int(F>B)]):
            keys=[(a,F,1,x) for x in range(F,stop,1280)]
            captured.update(keys)
            begin=min(times[key][0] for key in keys)
            lastdata=max(times[key][1] for key in keys)
            check(begin>=prev,'successive batches')
            prev=lastdata
            if not (a==0 and F==B and prefix):
                ack=(a,F,2,stop); captured.add(ack)
                check(times[ack][0]>=lastdata,'ACK before DATA')
                prev=times[ack][1]
            if F==B and a==0: check(attempt<=begin<=prev<=k,'failure timestamps')
            if F==B and a==1: check(retry<=begin<=prev<=rec,'recovery timestamps')
    check(set(groups)==captured,'sample completeness')
    check(attempt<=k<=retry<=rec and live(0,attempt) and live(0,k) and live(1,retry) and live(1,rec),'sender times and grant')
    check(retry-attempt>=(1 if prefix else 5)*10**6 and rec-attempt<(2 if prefix else 7)*10**6,'retry and recovery deadlines')
    return dict(trial=c.split('/')[0],control=len(o),first_tap_us=taps[0],last_tap_us=taps[-1],samples=sum(count.values()),sample_counts=count,grants_us=grants,interrupted_at=B,receiver_ranges=ranges,overlap_bytes=overlap,distinct_bytes=sum(y-x for x,y in ranges),retry_after_us=retry-attempt,recovery_us=rec-attempt,differences=dif)
out=dict(scope='Independent input-only STREAM-007 wire headers, counts, saved PCAP times, grant windows and sender timeline. Intervals half open, grants grouped by lane 0 then 1.',limitations='No cryptographic authentication, route policy, plaintext comparison or file digest. Overlap inferred by offsets and lengths only. No process, local installation, disk or unsampled claims.',trials=[trial(t) for t in d['trials']])
with Path('first.json').open('x') as file: json.dump(out,file,indent=2)
for t in out['trials']: print(t['trial'], t['control'], t['samples'], list(map(len,t['grants_us'])), t['recovery_us'],t['receiver_ranges'],t['overlap_bytes'],t['differences'])
