"""Exact-integer upper bounds on conditional exponents, not a SUF proof.
Any common iid joint law of forest words, including correlated lanes.
"""
from math import prod,log2
from itertools import product
import numpy as np
B=32; F=138600

def up(n): return (n**B).bit_length() # strict upper bound B log2 n

def coeff(caps):
    a=[1]
    for c in caps:
        b=[0]*(len(a)+c)
        for j,v in enumerate(a):
            for d in range(c+1): b[j+d]+=v
        a=b
    return a

def wire(n,k):
    fixed=121*(86+n)+3682+4*104+80+88
    rad=prod([623523,11,11,11,14,2128,194,164,194,164,512])*140**(86+n-k+32)*155**k
    return (fixed+(rad-1).bit_length()+7)//8

def rows():
    for h,c,g in product(range(4,16),range(2,10),(8,20)):
        a=coeff([c]*h+[g-1]); assert sum(a)==(c+1)**h*g
        for s in range(1,(h*c+g+1)//2+1):
            t=s-1; N=a[t]; M=sum(a[t:2*t+1]); v=h*c+s+h
            # upper bound exponent of exact-repeat and same-route max events
            # units 1/64 bit, ceil strictly via integer bit_length
            yield (h,c,g,s,N,M,v,4*h*B+up(M),2*(h*B+up(N)))

def optimize(rs,limit,kind):
    opts={}
    for row in rs:
        h,c,g,s,N,M,v,A,E=row
        val= A if kind=='max' else E
        key=h+1,v
        if v<=limit and val>opts.get(key,(-1,None))[0]:opts[key]=(val,row)
    opts=[(n,v,val,row) for (n,v),(val,row) in opts.items()]
    d=np.full((35,limit+1),-1000000,dtype=np.int32);d[0,0]=0
    parents=[]
    for k in range(1,7):
        e=np.full_like(d,-1000000);which=np.full_like(d,-1)
        for i,(n,v,val,row) in enumerate(opts):
            prev=d[:-n,:limit+1-v];cand=prev+val; dest=e[n:,v:]; sel=which[n:,v:]
            better=(cand>dest)&(prev>=0);dest[better]=cand[better];sel[better]=i
        d=e;parents.append(which)
        if k<2:continue
        val,n,v=max((int(d[n,v]),n,v) for n in range(35) if wire(n,k)<=2499 for v in range(limit+1))
        a,b=n,v;chosen=[]
        for j in range(k-1,-1,-1):
            i=parents[j][a,b];assert i>=0
            nn,vv,_,row=opts[i];chosen.append(row);a-=nn;b-=vv
        assert (a,b)==(0,0)
        print(kind,k,'upper exponent', (val+2*up(F))/(2*B),'n',n,'v',v,'wire',wire(n,k),'params',[r[:4] for r in chosen])

def test():
    for caps,t in [([2,2],2),([2,3,1],3),([3,3,3],4),([1]*5,2),([2]*5,3)]:
        words=[x for x in product(*(range(c+1) for c in caps)) if sum(x)==t]
        ma={tuple(map(max,zip(x,y))) for x in words for y in words}
        a=coeff(caps);assert len(words)==a[t] and len(ma)<=sum(a[t:2*t+1])
        # Exact uniform correlated-code cover and same-route bound on small subset.
        for subset in (words,words[::2],words[:max(1,len(words)//3)]):
            k=sum(all(z<=max(x,y) for x,y,z in zip(a,b,c)) for a,b,c in product(subset,repeat=3))
            M=len({tuple(map(max,zip(x,y))) for x in subset for y in subset})
            assert k*k*M>=len(subset)**6
        print('tiny',caps,t,len(words),len(ma),'pass')

if __name__=='__main__':
    test();rs=list(rows());print('profiles',len(set(r[:3] for r in rs)),'rows',len(rs))
    point=[next(r for r in rs if r[:4]==p) for p in [(8,8,20,21),(10,7,20,23),(13,6,20,25)]]
    print('costed point',[(r[:4],r[4],r[5]) for r in point], 'repeat',log2(F)+sum(r[0]+log2(r[4]) for r in point),'max',log2(F)+sum(2*r[0]+0.5*log2(r[5]) for r in point))
    optimize(rs,317,'max');optimize(rs,317,'repeat')
