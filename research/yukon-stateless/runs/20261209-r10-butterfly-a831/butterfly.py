import itertools, math, json, time
from functools import lru_cache
import numpy as np

def types(u,v):
    return [(1,2,4+4*v+2*u,2,0),(2,3,3+2*v+2*u,1,2),
            (1,4,2+2*u,0,4),(2,3,1+u,1,2),(1,2,0,2,0)]

def boxmul(a,c,V):
    out=[0]*min(V+1,len(a)+c);s=0
    for i in range(len(out)):
        if i<len(a):s+=a[i]
        if 0<=i-c-1<len(a):s-=a[i-c-1]
        out[i]=s
    return out

@lru_cache(None)
def compositions(n,k):
    if k==1:return [(n,)]
    return [(i,)+r for i in range(n+1) for r in compositions(n-i,k-1)]

@lru_cache(maxsize=1024)
def exactpoly(caps,V):
    a=[1]
    for c in caps:a=boxmul(a,c,V)
    return a

def exact(m,b,u,v,T,V,W):
    remain=T-m*(4+4*u+4*v)
    if remain<0:return 0,{}
    if b:
        c,r=divmod(remain,b);bases=[c]*(b-r)+[c+1]*r
    else:bases=[]
    counts={};ts=types(u,v)
    for ns in compositions(m,5):
        w=b+sum(n*t[1] for n,t in zip(ns,ts));shift=sum(n*t[2] for n,t in zip(ns,ts))
        if w>W or shift>V:continue
        nu=sum(n*t[3] for n,t in zip(ns,ts));nv=sum(n*t[4] for n,t in zip(ns,ts))
        mult=math.factorial(m)//math.prod(math.factorial(n) for n in ns)*2**(ns[1]+ns[3])
        caps=tuple(sorted(bases+[u]*nu+[v]*nv));poly=exactpoly(caps,V-shift)
        val=mult*(poly[V-shift] if V-shift<len(poly) else 0)
        counts[w]=counts.get(w,0)+val
    return sum(counts.values()),counts

@lru_cache(None)
def f(c,n):
    p=np.zeros(n);p[:c+1]=1
    return np.fft.rfft(p)
@lru_cache(None)
def zfun(n):return np.exp(-2j*np.pi*np.arange(n//2+1)/n)

def screen(m,b,u,v,T,V,W):
    remain=T-m*(4+4*u+4*v)
    if remain<0:return -1.
    n=1<<T.bit_length();fu,fv=f(u,n),f(v,n);z=zfun(n)
    a=(1+z**(4+4*v+2*u))*fu**2
    d=2*(z**(3+2*v+2*u)+z**(1+u))*fu*fv**2
    e=z**(2+2*u)*fv**4
    slack=W-b-2*m
    if slack<0:return -1.
    if slack>=2*m:p=(a+d+e)**m
    else:
        p=np.zeros_like(a)
        for ne in range(min(m,slack//2)+1):
            for nd in range(min(m-ne,slack-2*ne)+1):
                na=m-ne-nd;p+=math.comb(m,ne)*math.comb(m-ne,nd)*a**na*d**nd*e**ne
    if b:
        c,r=divmod(remain,b);p*=f(c,n)**(b-r)*f(c+1,n)**r
    return float(np.fft.irfft(p,n=n)[V])

def brute(u,v):
    edges=[];n=4;src=-1;sink=-2
    def chain(a,b,k):
        nonlocal n
        for i in range(k):edges.append((a,n));a=n;n+=1
        edges.append((a,b))
    for i in [0,1]:chain(src,i,u)
    for i in [0,1]:
        for j in [2,3]:chain(i,j,v)
    for j in [2,3]:chain(j,sink,u)
    out={}
    for mask in range(1<<n):
        def done(x):return x==src or (x>=0 and bool(mask>>x&1))
        if any(not done(a) and done(b) for a,b in edges):continue
        w=sum(done(a) and not done(b) for a,b in edges);rank=n-mask.bit_count();out[w,rank]=out.get((w,rank),0)+1
    pred={}
    for mult,w,s,nu,nv in types(u,v):
        p=exactpoly(tuple([u]*nu+[v]*nv),n)
        for i,c in enumerate(p):pred[w,s+i]=pred.get((w,s+i),0)+mult*c
    assert out==pred,(u,v,out,pred)
    return sum(out.values())

def run(T,V,W):
    cap,rem=divmod(T,W);target=exactpoly(tuple([cap]*(W-rem)+[cap+1]*rem),V)[V]
    print('baseline',T,V,W,math.log2(target),flush=True)
    best=[];n=0;start=time.monotonic()
    for m in range(1,W//2+1):
        maxuv=(T-4*m)//(4*m)
        for b in range(max(0,W-4*m),W-2*m+1):
            for u in sorted(set(range(0,maxuv+1,6))|set(range(min(5,maxuv+1)))|{maxuv}):
                vv=maxuv-u
                vs=[vv] if b==0 else sorted(set(range(0,vv+1,6))|set(range(min(5,vv+1)))|{vv})
                for v in vs:
                    val=screen(m,b,u,v,T,V,W);n+=1
                    if val>0:best.append((val,m,b,u,v))
        print('module',m,'n',n,'seconds',round(time.monotonic()-start,2),flush=True)
    best.sort(reverse=True);seen=set();refine=[]
    for _,m,b,u,v in best[:30]:
        for uu in range(max(0,u-5),u+6):
            for vv in range(max(0,v-5),v+6):
                p=m,b,uu,vv
                if p in seen:continue
                seen.add(p)
                if m*(4+4*uu+4*vv)>T:continue
                val=screen(*p,T,V,W)
                if val>0:refine.append((val,*p))
    top=sorted(best[:30]+refine,reverse=True);records=[];done=set()
    for approx,m,b,u,v in top:
        p=(m,b,u,v)
        if p in done:continue
        done.add(p);value,counts=exact(*p,T,V,W)
        if not value:continue
        records.append({'m':m,'b':b,'u':u,'v':v,'count':str(value),'bits':math.log2(value),'by_width':{str(k):str(v) for k,v in counts.items()},'relative_fft_error':abs(approx/value-1)})
        if len(records)==20:break
    records.sort(key=lambda x:int(x['count']),reverse=True);per=[]
    for m in range(1,W//2+1):
        a=next((x for x in best if x[1]==m),None)
        if a:
            _,mm,b,u,v=a;value,counts=exact(mm,b,u,v,T,V,W);per.append([m,b,u,v,math.log2(value) if value else None])
    return {'T':T,'V':V,'W':W,'baseline':str(target),'baseline_bits':math.log2(target),'coarse_evaluations':n,'refine_evaluations':len(seen),'best':records,'per_module_coarse':per}

if __name__=='__main__':
    print('brute',[(u,v,brute(u,v)) for u,v in itertools.product(range(3),repeat=2)],flush=True)
    for m,b,u,v in [(1,4,3,4),(2,2,4,3),(3,3,2,3),(4,4,1,2)]:
        a,_=exact(m,b,u,v,200,85,12);fv=screen(m,b,u,v,200,85,12)
        assert abs(fv/a-1)<1e-8 if a else abs(fv)<1e-3
    out=[]
    for args in [(950,399,21),(1134,444,20)]:
        out.append(run(*args));open('output.json','w').write(json.dumps(out,indent=2)+'\n');print('best',out[-1]['best'][0],flush=True)
