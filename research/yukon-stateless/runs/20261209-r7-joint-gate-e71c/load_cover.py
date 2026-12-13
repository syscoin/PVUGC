#!/usr/bin/env python3
"""Exact histogram of same-route max-cover events at arbitrary iid history load.
The final probability is enclosed with outward-rounded integer fixed point.
Not a full security game; ignores cross-route and other coverage.
"""
from collections import defaultdict
from pathlib import Path
from functools import lru_cache
from itertools import product
from math import comb,factorial,prod,log2
from fractions import Fraction
D=1<<384

@lru_cache(None)
def words(caps,guard,s):
    if guard<1 or min(caps,default=0)<0 or s<1:return 0
    a=[1]+[0]*(s-1)
    for c in caps+(guard-1,):
        sm=0;b=[]
        for i in range(s):
            sm+=a[i]-(a[i-c-1] if i>c else 0);b.append(sm)
        a=b
    return a[s-1]

def profiles(h,c,s):
    # enumerate nondecreasing edge tuples whose sum <= s-1
    def rec(a,left,start,S):
        if not left:
            yield tuple(a),S;return
        for j in range(start,min(c,S//left)+1):
            yield from rec(a+[j],left-1,j,S-j)
    yield from rec([],h,0,s-1)

@lru_cache(None)
def histogram(h,c,g,s):
    N=words((c,)*h,g,s); A=defaultdict(int);tot=0
    for ts,remaining in profiles(h,c,s):
        tg=remaining+1
        if not 1<=tg<=g:continue
        m=tuple(ts.count(j) for j in range(c+1));wt=factorial(h)//prod(factorial(v) for v in m);tot+=wt
        for k in product(*(range(v+1) for v in m)):
            n=sum(k);mult=wt*prod(comb(v,z) for v,z in zip(m,k))
            if n%2:mult=-mult
            caps=tuple(j-1 for j,z in enumerate(k) for _ in range(z))+(c,)*(h-n)
            A[words(caps,g,s)]+=mult
            A[words(caps,tg-1,s)]-=mult
    assert tot==N and sum(A.values())==0
    return N,{k:v for k,v in A.items() if v}

def pow_interval(num,den,q):
    lo=num*D//den;hi=(num*D+den-1)//den
    a=b=D
    while q:
        if q&1:a=a*lo//D;b=(b*hi+D-1)//D
        q//=2
        if q:lo=lo*lo//D;hi=(hi*hi+D-1)//D
    return a,b

def cover(h,c,g,s,q):
    N,A=histogram(h,c,g,s);R=1<<h;den=R*N
    lo=hi=0
    for B,v in A.items():
        a,b=pow_interval(den-N+B,den,q)
        if v<0:a,b=b,a
        lo+=a*v;hi+=b*v
    return Fraction(max(0,lo),N*D),min(Fraction(1),Fraction(hi,N*D))

def brute(h,c,g,s,q):
    # direct exact sum for q=1 or 2 on tiny examples, including routes.
    ws=[t for t in product(*([range(c+1)]*h+[range(1,g+1)])) if sum(t)==s]
    R=1<<h;K=sum(all(z<=max(x,y) for x,y,z in zip(a,b,t)) for a,b,t in product(ws,repeat=3));N=len(ws)
    if q==1:return Fraction(1,R*N)
    return Fraction(K+2*(R-1)*N*N,R*R*N**3)

def logs(x):return log2(x.denominator)-log2(x.numerator) if x else float('inf')

if __name__=='__main__':
    cases=0
    for h,c,g,s in [(1,2,2,2),(2,2,3,3),(3,2,2,4),(4,1,2,3),(4,2,1,4)]:
        for q in (1,2):
            lo,hi=cover(h,c,g,s,q);assert lo<=brute(h,c,g,s,q)<=hi;cases+=1
    print('tiny exact crosschecks',cases,flush=True)
    # verify q=2 matches independently generated R4 coefficient data for selected lanes.
    rows={tuple(map(int,l.split()[:4])):tuple(map(int,l.split()[4:])) for p in Path('.').glob('counts-*.txt') for l in p.read_text().splitlines()}
    # strongest screen profile for each d from direct_screen.py
    candidates={1:[(7,8,20,22)]*2+[(10,8,20,28)]*4,
                2:[(7,8,20,22)]*2+[(9,8,20,28)]+[(10,8,20,28)]*3,
                3:[(7,8,20,22)]*5+[(8,8,20,25)]*2,
                4:[(7,8,20,22)]*6+[(8,8,20,25)]}
    for lane in sorted(set(t for lanes in candidates.values() for t in lanes)):
        N,K=rows[lane];R=1<<lane[0];p=Fraction(K+2*(R-1)*N*N,R*R*N**3)
        lo,hi=cover(*lane,2);assert lo<=p<=hi
        print('reference pair count verified',lane,'histogram bins',len(histogram(*lane)[1]),flush=True)
    for d,lanes in candidates.items():
        P=(2**(d+9))*4864*2176
        # Minimum load mean across retained upper leaf weight tiers (25 vs 36).
        mu=Fraction(2**40*25,P);qhalf=mu.numerator//(2*mu.denominator)
        print('d',d,'min ideal mean load',float(mu),'half-floor',qhalf,flush=True)
        for q in (2,8,32,128,qhalf):
            bounds=[cover(*lane,q) for lane in lanes]
            lo=prod(a for a,b in bounds)/138600;hi=prod(b for a,b in bounds)/138600
            print(' d',d,'q',q,'same-route sufficient event exponent interval',logs(hi),logs(lo),
                  'lower-bound violates prior fixed-target comparison',lo*(1<<127)>1,flush=True)
