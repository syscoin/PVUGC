"""Correlate *depth* distributions, not route prefixes. Exact abstract event counts.
Uniform code on three lanes with guard-label sum modulo q fixed. Not a signer.
"""
from fractions import Fraction as F
from itertools import product
from pathlib import Path
from math import prod,log2
from random import Random
from collections import defaultdict
import subprocess

POINTS=[[(8,8,20,21),(10,7,20,23),(13,6,20,25)],[(7,6,20,18),(9,7,20,24),(15,7,20,34)]]

def load(p):
    path=Path('guard-'+'-'.join(map(str,p))+'.txt')
    if not path.exists():path.write_bytes(subprocess.check_output(['./guard_label',*map(str,p)]))
    n={};K=[]
    for line in path.read_text().splitlines():
        t,*a=line.split();a=list(map(int,a))
        if t=='N':n[a[0]]=a[1]
        else:K.append(tuple(a))
    return (2**p[0],n,K)

def counts(lane,labels,q):
    R,n,K=lane;N=[0]*q
    T=defaultdict(int)
    for t,v in n.items():N[labels[t]]+=v
    for a,b,t,v in K:T[labels[a],labels[b],labels[t]]+=R*v
    for a,b,c in product(range(q),repeat=3):
        T[a,b,c]+=R*(R-1)*((N[c]*N[b] if a==c else 0)+(N[c]*N[a] if b==c else 0))
    return ([R*x for x in N],dict(T))

def conv(a,b,q):
    C=[0]*q
    for i,j in product(range(q),repeat=2):C[(i+j)%q]+=a[i]*b[j]
    return C

def conv3(a,b,q):
    C=defaultdict(int)
    for (i,j,k),v in a.items():
        if not v:continue
        for (l,m,n),w in b.items():
            if w:C[(i+l)%q,(j+m)%q,(k+n)%q]+=v*w
    return C

def scores(tables,q):
    N0,N1,N2=[t[0] for t in tables];T0,T1,T2=[t[1] for t in tables]
    N=conv(conv(N0,N1,q),N2,q)
    U=conv3(T0,T1,q)
    C=[sum(v*T2.get(((r-a)%q,(r-b)%q,(r-c)%q),0) for (a,b,c),v in U.items()) for r in range(q)]
    return [(F(c,n**3),n,r) for r,(n,c) in enumerate(zip(N,C)) if n]

def exp(p):return log2(p.denominator)-log2(p.numerator)

def labelfun(lane,q,mode):
    _,n,_=lane;g=max(n);cum=0;total=sum(n.values());L={}
    for t in sorted(n):
        if mode=='mod':v=(t-1)%q
        elif mode=='range':v=(t-1)*q//g
        elif mode=='quantile':v=min(q-1,(2*cum+n[t])*q//(2*total))
        else:raise ValueError(mode)
        L[t]=v;cum+=n[t]
    return L

def tiny():
    p=(1,1,2,2);lane=load(p);L={1:0,2:1};table=counts(lane,L,2)
    from itertools import product
    words=[(r,(d,g)) for r,d,g in product(range(2),range(2),range(1,3)) if d+g==2]
    code=[x for x in product(words,repeat=3) if sum(w[1][-1]-1 for w in x)%2==0]
    def cover(a,b,t):return t==a or t==b or (a[0]==b[0]==t[0] and all(z<=max(x,y) for x,y,z in zip(a[1],b[1],t[1])))
    K=sum(all(cover(a,b,t) for a,b,t in zip(x,y,z)) for x,y,z in product(code,repeat=3))
    v=next(x for x in scores([table]*3,2) if x[2]==0)
    assert v[:2]==(F(K,len(code)**3),len(code));print('tiny guard parity exhaustive',len(code),K,v[0])

def run(point,seed):
    lanes=list(map(load,point));alltables=[counts(l,{t:0 for t in l[1]},1) for l in lanes]
    p0,N0,_=scores(alltables,1)[0]
    print('point',point,'baseline exponent incl carry',exp(p0/138600),'raw bits',log2(N0))
    best=(p0,N0,0,None);tested=0
    for q in (2,3,4,5,6,8):
        for mode in ('mod','range','quantile'):
            labs=[labelfun(l,q,mode) for l in lanes];out=scores([counts(l,a,q) for l,a in zip(lanes,labs)],q);tested+=len(out)
            v=min(out)
            if v[0]<best[0]:best=(*v,(q,mode,labs))
            print('structured',q,mode,'best exponent',exp(v[0]/138600),'change bits',exp(v[0]/p0),'density',float(F(v[1],N0)))
    # Random nonconstant binary bucketings; keep best binary for coordinate descent.
    rng=Random(seed);binary=None
    for _ in range(128):
        labs=[]
        for l in lanes:
            a={t:rng.randrange(2) for t in l[1]}
            if len(set(a.values()))<2:a[min(a)]=1-a[min(a)]
            labs.append(a)
        t=[counts(l,a,2) for l,a in zip(lanes,labs)];out=scores(t,2);tested+=len(out);v=min(out)
        if binary is None or v[0]<binary[0]:binary=(*v,[dict(a) for a in labs])
    for sweep in range(2):
        p,n,r,labs=binary
        tables=[counts(l,a,2) for l,a in zip(lanes,labs)]
        for i,l in enumerate(lanes):
            for g in sorted(l[1]):
                old=labs[i][g];labs[i][g]=1-old
                if len(set(labs[i].values()))<2:labs[i][g]=old;continue
                trial=tables.copy();trial[i]=counts(l,labs[i],2);out=scores(trial,2);tested+=len(out);v=min(out)
                if v[0]<p:p,n,r=v;tables=trial
                else:labs[i][g]=old
        binary=(p,n,r,labs)
    if binary[0]<best[0]:best=(*binary[:3],(2,'optimized',binary[3]))
    print('optimized binary', 'exponent',exp(binary[0]/138600),'change bits',exp(binary[0]/p0),'density',float(F(binary[1],N0)),'residue',binary[2],'labels',binary[3])
    print('overall best incl baseline',exp(best[0]/138600),'change bits',exp(best[0]/p0),'density',float(F(best[1],N0)),'tests',tested,'spec',best[3])
    print('exact baseline numerator/denominator',p0.numerator,p0.denominator)
    print('exact best binary numerator/denominator',binary[0].numerator,binary[0].denominator)

if __name__=='__main__':
    tiny()
    for i,p in enumerate(POINTS):run(p,2026120905+i)
