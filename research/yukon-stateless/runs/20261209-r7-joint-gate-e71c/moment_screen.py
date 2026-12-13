#!/usr/bin/env python3
"""Exact-integer necessary bounds for fresh outer-judge trials.
No cryptographic signing, no proof checker. All threshold tests integer.
"""
from math import comb, log2
from functools import lru_cache
from fractions import Fraction
from itertools import product
B = 3744996
D = 1 << 256
M = 1 << 127
EPS = D >> 128
# Blocks b= floor(B/64), so true moment ratio >= r (proved in report).
b = B//64
rn, rd = 1189200, 1000000
J = 512
assert rn**4*B <= 2*(B-(B-64*b))*rd**4
# exact odd alternating binomial truncation, valid when b*p <=1.
def block_lower(K, n=b, denom=M, scale=D):
    assert 0 <= K*n <= denom
    # odd degree 9; binomial terms monotonic; omitted tail nonnegative.
    deg=min(n,9)
    den=denom**deg
    num=sum((-1)**j*comb(n,j)*K**j*denom**(deg-j) for j in range(deg+1))
    return max(0,num*scale//den)

def moment_lb(K):
    a=block_lower(K)
    surv=D
    power=D
    total=D
    for j in range(1,J+1):
        surv=surv*a//D
        # Pr[N >= j*b] >= survival after j*b fresh trials - failure.
        incr=(rn-rd)*power*max(0,surv-EPS)//(rd*D)
        total+=incr
        power=power*rn//rd
    return total

def first_not_excluded():
    lo,hi=0,M//b
    assert moment_lb(lo)>65536*D
    assert moment_lb(hi)<=65536*D
    while lo+1<hi:
        m=(lo+hi)//2
        if moment_lb(m)>65536*D:lo=m
        else:hi=m
    return hi

@lru_cache(None)
def envelope(W,V):
    # R6 optimistic seed-group/antichain envelope. Ignore caps and group costs.
    return max(comb((W+t)//2,t)*comb(V-2*t+W-t-1,W-t-1)
               for t in range(min(W-1,V//2)+1))

def minV(W,K,limit=10000):
    if envelope(W,limit)<K:return limit+1
    lo,hi=0,limit
    while lo<hi:
        m=(lo+hi)//2
        if envelope(W,m)>=K:hi=m
        else:lo=m+1
    return lo

def dp(K,Wmax=120):
    mins=[0]+[minV(w,K) for w in range(1,Wmax+1)]
    tab=[[0]+[10**9]*Wmax]
    for d in range(1,7):
        tab.append([min((tab[-1][w-v]+mins[v] for v in range(1,w+1)),default=10**9) for w in range(Wmax+1)])
    return mins,tab

def check():
    # Independently compare small block lower bounds against exact binomial powers.
    cases=0
    for n in range(1,25):
        for den in (32,64,128,256):
            for k in range(den//n+1):
                v=block_lower(k,n,den,D)
                assert Fraction(v,D)<=Fraction(den-k,den)**n
                cases+=1
    # Check exact finite tail identity on small capped geometric variables.
    moments=0
    for p in (Fraction(1,4), Fraction(1,2), Fraction(3,4)):
        for r in (Fraction(3,2),Fraction(2),Fraction(3)):
            for cap in range(1,11):
                dist=[p*(1-p)**(n-1) for n in range(1,cap)]+[(1-p)**(cap-1)]
                direct=sum(r**n*q for n,q in enumerate(dist,1))
                tail=1+sum((r-1)*r**(j-1)*(1-p)**(j-1) for j in range(1,cap+1))
                assert direct==tail
                moments+=1
    print('binomial lower bound crosschecks',cases,'tail identity crosschecks',moments)

if __name__=='__main__':
    check()
    K=first_not_excluded()
    # The block polynomial monotonicity follows from derivative (report).
    print('B',B,'b',b,'r',rn,rd,'J',J,'K_min',K,'log2',log2(K),'p',K/M)
    assert moment_lb(K-1)>65536*D>=moment_lb(K)
    # Decimal output may round both sides to 65536; exact integer differences.
    print('lb(K-1)-budget scaled',moment_lb(K-1)-65536*D)
    print('budget-lb(K) scaled',65536*D-moment_lb(K))
    print('previous mean-only threshold', (M+B-1)//B, 'new multiplicative factor', K/((M+B-1)//B))
    for label,k in [('mean', (M+B-1)//B),('finite_moment',K)]:
        v,t=dp(k)
        print(label,'single min suffix',[(w,v[w]) for w in range(17,25)])
        print(label,'min suffix with <=86 fields',[(d,min(t[d][:87])) for d in (3,4,5,6)])
        for lim in (2049,1686):
            print(label,'min fields at',lim,[(d,next((w for w in range(1,121) if t[d][w]<=lim),None)) for d in (3,4,5,6)])
